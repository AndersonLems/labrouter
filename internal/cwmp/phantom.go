package cwmp

// Phantom CPEs are lab-only "ghost" devices. They never touch the host radio,
// DHCP, firewall or routing: each one simply performs CWMP Inform sessions to
// the SAME ACS as the real device, but with a distinct DeviceId
// (OUI-ProductClass-SerialNumber), so GenieACS/SGP registers it as a separate
// online equipment. This gives the global dashboard a realistic mix of
// vendors, models and WAN modes (PPPoE vs IPoE) without extra hardware.
//
// Safety: phantoms are deliberately read-only toward the ACS. They answer
// GetParameterValues/GetParameterNames from a small static tree, keep
// SetParameterValues in memory, simulate Reboot (UpTime back to zero and a
// "1 BOOT"/"M Reboot" Inform a few seconds later), acknowledge
// FactoryReset/Download/etc. without doing anything, and never raise a
// SOAP Fault for an unknown parameter (they return it empty instead). A ghost
// that never faults cannot pile faulted tasks onto a self-hosted ACS.

import (
	"bytes"
	"context"
	"crypto/sha1"
	"fmt"
	"io"
	"lab-router/internal/model"
	"lab-router/internal/service"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/icholy/digest"
)

const (
	phantomStore  = "cwmp_phantoms"
	phantomSeeded = "cwmp_phantoms_seeded"
	MaxPhantoms   = 8
)

// phantomBoot anchors each ghost's UpTime to this process start, plus a stable
// per-device offset, so their uptimes look plausible and differ from each other.
var phantomBoot = time.Now()

type Phantom struct {
	Manufacturer string `json:"manufacturer"`
	OUI          string `json:"oui"` // 6 hex chars, uppercase (IEEE assignment)
	ProductClass string `json:"product_class"`
	Serial       string `json:"serial"`
	Software     string `json:"software_version"`
	Hardware     string `json:"hardware_version"`
	Mode         string `json:"mode"`               // "pppoe" or "ipoe"
	Disabled     bool   `json:"disabled,omitempty"` // true: kept in the list but stops informing (goes offline in the ACS)
	// PPPIndex is the WANPPPConnection instance the PPPoE lives on (0 or 1 = .1).
	// Lets two ghosts of the SAME model expose different trees (.1 vs .2), the
	// way real firmware/provisioning variants do, to test ACS templates.
	PPPIndex int `json:"ppp_index,omitempty"`
	// DataModel is "tr098" (default, InternetGatewayDevice.) or "tr181" (Device.).
	DataModel string            `json:"data_model,omitempty"`
	Telemetry *PhantomTelemetry `json:"telemetry,omitempty"`
}

// phantomValues keeps what the ACS wrote via SetParameterValues, per ghost, so a
// later GetParameterValues/Inform reflects it (in memory: reset on restart).
var phantomValues = struct {
	sync.Mutex
	m map[string]map[string]string
}{m: map[string]map[string]string{}}

func (p Phantom) id() string { return strings.ToUpper(p.OUI) + "-" + p.ProductClass + "-" + p.Serial }

// PhantomCRBase, when set (e.g. "http://172.24.0.1:7549"), makes every ghost
// advertise a real ConnectionRequestURL (<base>/<id>) served by
// PhantomCRHandler, so the ACS "Summon"/connection_request works. Empty keeps
// the old unreachable CGNAT URL (tasks wait for the next periodic Inform).
var PhantomCRBase string

// phantomKick carries ghost ids whose connection request arrived.
var phantomKick = make(chan string, 16)

// PhantomCRHandler answers ACS connection requests for ghosts: GET /<id>.
// It only queues a session; the Inform with "6 CONNECTION REQUEST" is sent by Run.
func PhantomCRHandler(ph Phantoms) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, e := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/"))
		if e != nil {
			http.NotFound(w, r)
			return
		}
		for _, p := range ph.List() {
			if p.id() == id && !p.Disabled {
				select {
				case phantomKick <- id:
				default: // a session is already pending for someone; ACS will retry
				}
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		http.NotFound(w, r)
	})
}

func (p Phantom) pppIndex() int {
	if p.PPPIndex < 1 {
		return 1
	}
	return p.PPPIndex
}

// writable reports whether the ACS may set this leaf on the ghost.
func writable(name string) bool {
	wan := []string{".Enable", ".Username", ".Password", ".ConnectionType", ".NATEnabled", ".Name", ".DNSServers"}
	wlan := []string{".Enable", ".RadioEnabled", ".SSID", ".Channel", ".AutoChannelEnable", ".KeyPassphrase",
		".SSIDAdvertisementEnabled", ".BeaconType", ".X_LAB_BandWidth"}
	check := func(part string, leaves []string) bool {
		if !strings.Contains(name, part) || strings.Contains(name, ".AssociatedDevice.") {
			return false
		}
		for _, s := range leaves {
			if strings.HasSuffix(name, s) {
				return true
			}
		}
		return false
	}
	return check(".WANPPPConnection.", wan) || check(".WANIPConnection.", wan) || check(".WLANConfiguration.", wlan) ||
		check(".PPP.Interface.", []string{".Enable", ".Username", ".Password"}) ||
		check(".WiFi.SSID.", []string{".Enable", ".SSID"}) ||
		check(".WiFi.Radio.", []string{".Enable", ".Channel", ".AutoChannelEnable", ".OperatingChannelBandwidth"}) ||
		check(".WiFi.AccessPoint.", []string{".Enable", ".SSIDAdvertisementEnabled", ".Security.KeyPassphrase"})
}

// DefaultPhantoms are the two ghosts seeded for the lab: a Wi-Fi 6 router in
// PPPoE mode and an ONU/router in IPoE mode, each with a real vendor OUI from
// the public IEEE registry (Huawei 00:18:82, ZTE 00:15:EB).
func DefaultPhantoms() []Phantom {
	return []Phantom{
		{Manufacturer: "Huawei", OUI: "001882", ProductClass: "AX2", Serial: "LAB-AX2-0001", Software: "V5R020C10", Hardware: "RevA", Mode: "pppoe"},
		{Manufacturer: "ZTE", OUI: "0015EB", ProductClass: "XCV", Serial: "LAB-XCV-0001", Software: "V9.0.10P2", Hardware: "V1.0", Mode: "ipoe"},
	}
}

func (p Phantom) validate() error {
	switch {
	case strings.TrimSpace(p.Serial) == "" || len(p.Serial) > 64:
		return fmt.Errorf("serial do CPE fantasma inválido")
	case len(p.OUI) != 6 || strings.Trim(strings.ToUpper(p.OUI), "0123456789ABCDEF") != "":
		return fmt.Errorf("OUI deve ter 6 dígitos hexadecimais (ex.: 001882)")
	case strings.TrimSpace(p.Manufacturer) == "" || strings.TrimSpace(p.ProductClass) == "":
		return fmt.Errorf("fabricante e product class são obrigatórios")
	case p.Mode != "pppoe" && p.Mode != "ipoe":
		return fmt.Errorf("modo deve ser pppoe ou ipoe")
	case p.PPPIndex < 0 || p.PPPIndex > 8:
		return fmt.Errorf("ppp_index deve estar entre 1 e 8")
	case p.DataModel != "" && p.DataModel != "tr098" && p.DataModel != "tr181":
		return fmt.Errorf("data_model deve ser tr098 ou tr181")
	}
	if p.Telemetry != nil {
		return p.Telemetry.validate()
	}
	return nil
}

// externalIP derives a deterministic address in the CGNAT range (100.64.0.0/10)
// from the identity, so it is clearly a lab value and never collides with a real
// customer IP. The same phantom always reports the same WAN IP.
func (p Phantom) externalIP() string {
	h := sha1.Sum([]byte(p.OUI + "-" + p.Serial))
	return fmt.Sprintf("100.64.%d.%d", h[0], int(h[1])%254+1)
}

// phantomRebootDelay is how long a ghost stays "rebooting" (silent) between the
// RebootResponse and its "1 BOOT"/"M Reboot" Inform, like a real CPE.
var phantomRebootDelay = 20 * time.Second

// phantomReboots tracks ACS-requested reboots per ghost id, in memory: a process
// restart power-cycles every ghost back to its stable base uptime anyway.
//   - requested: Reboot RPC answered in the current session (applied when it ends)
//   - at: when the ghost "came back up"; UpTime counts from here
//   - bootPending: the next Inform must carry "1 BOOT" + "M Reboot"
var phantomReboots = struct {
	sync.Mutex
	requested   map[string]bool
	at          map[string]time.Time
	bootPending map[string]bool
}{requested: map[string]bool{}, at: map[string]time.Time{}, bootPending: map[string]bool{}}

// requestReboot is called from handle: a real CPE only reboots after the
// session ends, so the reboot itself is applied by applyReboot.
func requestPhantomReboot(id string) {
	phantomReboots.Lock()
	phantomReboots.requested[id] = true
	phantomReboots.Unlock()
}

// applyPhantomReboot turns a pending request into a reboot that "finished" at
// now; it reports whether there was one.
func applyPhantomReboot(id string, now time.Time) bool {
	phantomReboots.Lock()
	defer phantomReboots.Unlock()
	if !phantomReboots.requested[id] {
		return false
	}
	delete(phantomReboots.requested, id)
	phantomReboots.at[id] = now
	phantomReboots.bootPending[id] = true
	return true
}

func phantomRebootedAt(id string) (time.Time, bool) {
	phantomReboots.Lock()
	defer phantomReboots.Unlock()
	at, ok := phantomReboots.at[id]
	return at, ok
}

func phantomBootPending(id string) bool {
	phantomReboots.Lock()
	defer phantomReboots.Unlock()
	return phantomReboots.bootPending[id]
}

func clearPhantomBootPending(id string) {
	phantomReboots.Lock()
	delete(phantomReboots.bootPending, id)
	phantomReboots.Unlock()
}

func (p Phantom) uptime() int64 {
	if at, ok := phantomRebootedAt(p.id()); ok {
		return max(int64(time.Since(at).Seconds()), 0)
	}
	h := sha1.Sum([]byte(p.Serial))
	base := int64(h[2])*3600 + int64(h[3])*60 // 0–~10 days of pre-existing uptime
	return base + int64(time.Since(phantomBoot).Seconds())
}

// params is the full static subtree the ghost exposes to the ACS: TR-098
// (InternetGatewayDevice.) by default, or TR-181 (Device.) when DataModel is "tr181".
func (p Phantom) params() []Parameter {
	out := []Parameter{}
	add := func(n, t, v string) { out = append(out, Parameter{Name: n, Type: t, Value: v}) }
	ip := p.externalIP()
	root := Root
	if p.DataModel == "tr181" {
		root = "Device."
	}
	add(root+"DeviceInfo.Manufacturer", "string", p.Manufacturer)
	add(root+"DeviceInfo.ManufacturerOUI", "string", strings.ToUpper(p.OUI))
	add(root+"DeviceInfo.ProductClass", "string", p.ProductClass)
	add(root+"DeviceInfo.SerialNumber", "string", p.Serial)
	add(root+"DeviceInfo.SoftwareVersion", "string", p.Software)
	add(root+"DeviceInfo.HardwareVersion", "string", p.Hardware)
	add(root+"DeviceInfo.UpTime", "unsignedInt", strconv.FormatInt(p.uptime(), 10))
	crURL := "http://" + ip + ":7547/"
	if PhantomCRBase != "" {
		crURL = strings.TrimSuffix(PhantomCRBase, "/") + "/" + url.PathEscape(p.id())
	}
	add(root+"ManagementServer.ConnectionRequestURL", "string", crURL)
	add(root+"ManagementServer.ParameterKey", "string", "")
	add(root+"ManagementServer.PeriodicInformEnable", "boolean", "true")
	if p.DataModel == "tr181" {
		p.tr181Params(add, ip)
	} else {
		p.wanParams(add, ip)
		p.lanParams(add)
	}
	p.telemetryParams(add)
	phantomValues.Lock()
	for i := range out {
		if v, ok := phantomValues.m[p.id()][out[i].Name]; ok {
			out[i].Value = v
		}
	}
	phantomValues.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mac derives a stable, locally administered MAC from the ghost identity
// (first octet 0x02), so each ghost/interface always reports the same address.
func (p Phantom) mac(salt string) string {
	h := sha1.Sum([]byte(p.OUI + "-" + p.Serial + "-" + salt))
	return fmt.Sprintf("02:%02X:%02X:%02X:%02X:%02X", h[0], h[1], h[2], h[3], h[4])
}

// wanUptime is how long the WAN session has been up: a bit less than the box.
func (p Phantom) wanUptime() int64 {
	if _, ok := phantomRebootedAt(p.id()); ok {
		return max(p.uptime()-15, 0) // after a reboot the PPP/DHCP comes up ~15 s after the box
	}
	h := sha1.Sum([]byte("wan-" + p.Serial))
	up := p.uptime() - int64(h[0])*60
	if up < 60 {
		up = 60
	}
	return up
}

// wanParams exposes the WAN the way SGP's GenieACS reader expects it:
// WANCommonInterfaceConfig.Connection.1.ActiveConnectionServiceID points to the
// live connection, which carries DefaultGateway/Uptime/MACAddress/credentials.
func (p Phantom) wanParams(add func(n, t, v string), ip string) {
	wd := Root + "WANDevice.1."
	wc := wd + "WANConnectionDevice.1."
	gw := ip[:strings.LastIndex(ip, ".")] + ".1"
	up := strconv.FormatInt(p.wanUptime(), 10)
	add(wd+"WANCommonInterfaceConfig.WANAccessType", "string", "GPON")
	add(wd+"WANCommonInterfaceConfig.PhysicalLinkStatus", "string", "Up")
	add(wd+"WANCommonInterfaceConfig.Layer1UpstreamMaxBitRate", "unsignedInt", "1244000000")
	add(wd+"WANCommonInterfaceConfig.Layer1DownstreamMaxBitRate", "unsignedInt", "2488000000")
	add(wd+"WANCommonInterfaceConfig.NumberOfActiveConnections", "unsignedInt", "1")
	var w string
	if p.Mode == "pppoe" {
		add(wc+"WANPPPConnectionNumberOfEntries", "unsignedInt", "1")
		w = wc + "WANPPPConnection." + strconv.Itoa(p.pppIndex())
		add(w+".Enable", "boolean", "true")
		add(w+".Name", "string", "pppoe_internet")
		add(w+".ConnectionStatus", "string", "Connected")
		add(w+".ConnectionType", "string", "IP_Routed")
		add(w+".TransportType", "string", "PPPoE")
		add(w+".PPPAuthenticationProtocol", "string", "CHAP")
		add(w+".Username", "string", "lab-"+strings.ToLower(p.ProductClass)+"@isp")
		add(w+".Password", "string", "lab123")
		add(w+".RemoteIPAddress", "string", gw)
		add(w+".MaxMRUSize", "unsignedInt", "1492")
		add(w+".LastConnectionError", "string", "ERROR_NONE")
	} else {
		add(wc+"WANIPConnectionNumberOfEntries", "unsignedInt", "1")
		w = wc + "WANIPConnection.1"
		add(w+".Enable", "boolean", "true")
		add(w+".Name", "string", "ipoe_internet")
		add(w+".ConnectionStatus", "string", "Connected")
		add(w+".ConnectionType", "string", "IP_Routed")
		add(w+".AddressingType", "string", "DHCP")
		add(w+".SubnetMask", "string", "255.255.255.0")
		add(w+".MaxMTUSize", "unsignedInt", "1500")
	}
	add(w+".ExternalIPAddress", "string", ip)
	add(w+".DefaultGateway", "string", gw)
	add(w+".DNSServers", "string", "1.1.1.1,8.8.8.8")
	add(w+".MACAddress", "string", p.mac("wan"))
	add(w+".Uptime", "unsignedInt", up)
	add(w+".NATEnabled", "boolean", "true")
	add(wd+"WANCommonInterfaceConfig.Connection.1.ActiveConnectionDeviceContainer", "string", strings.TrimSuffix(wc, "."))
	add(wd+"WANCommonInterfaceConfig.Connection.1.ActiveConnectionServiceID", "string", w)
}

// phantomClient is a fake LAN/Wi-Fi client of a ghost.
type phantomClient struct {
	name, iface string
	wlan        int // 0 = cabled; otherwise the WLANConfiguration index
	signal      int // dBm, Wi-Fi only
}

var phantomClients = []phantomClient{
	{"desktop-sala", "Ethernet", 0, 0},
	{"smart-tv", "Ethernet", 0, 0},
	{"celular-ana", "802.11", 1, -48},
	{"notebook-trabalho", "802.11", 5, -61},
}

// lanParams exposes LAN, Wi-Fi (2.4 GHz on .1, guest on .2, 5 GHz on .5, the
// common Huawei/ZTE layout), Hosts and Wi-Fi AssociatedDevice entries.
func (p Phantom) lanParams(add func(n, t, v string)) {
	ld := Root + "LANDevice.1."
	suffix := strings.ToUpper(p.Serial)
	if len(suffix) > 4 {
		suffix = suffix[len(suffix)-4:]
	}
	add(ld+"LANHostConfigManagement.IPInterface.1.IPInterfaceIPAddress", "string", "192.168.1.1")
	add(ld+"LANHostConfigManagement.IPInterface.1.IPInterfaceSubnetMask", "string", "255.255.255.0")
	add(ld+"LANHostConfigManagement.DHCPServerEnable", "boolean", "true")
	add(ld+"LANHostConfigManagement.MinAddress", "string", "192.168.1.100")
	add(ld+"LANHostConfigManagement.MaxAddress", "string", "192.168.1.200")
	add(ld+"LANHostConfigManagement.DNSServers", "string", "192.168.1.1")

	type radio struct {
		idx                                          int
		ssid, band, std, width, chans, channel, pass string
		on                                           bool
	}
	radios := []radio{
		{1, "LAB-" + suffix, "2.4GHz", "b,g,n", "40MHz", "1-13", "6", "lab12345", true},
		{2, "LAB-" + suffix + "-VISITANTE", "2.4GHz", "b,g,n", "20MHz", "1-13", "6", "visitante123", true},
		{5, "LAB-" + suffix + "-5G", "5GHz", "a,n,ac", "80MHz", "36,40,44,48,149,153,157,161", "44", "lab12345", true},
	}
	add(ld+"LANWLANConfigurationNumberOfEntries", "unsignedInt", strconv.Itoa(len(radios)))
	for _, r := range radios {
		w := ld + "WLANConfiguration." + strconv.Itoa(r.idx) + "."
		add(w+"Enable", "boolean", strconv.FormatBool(r.on))
		add(w+"RadioEnabled", "boolean", "true")
		add(w+"Status", "string", "Up")
		add(w+"SSID", "string", r.ssid)
		add(w+"BSSID", "string", p.mac("wlan"+strconv.Itoa(r.idx)))
		add(w+"SSIDAdvertisementEnabled", "boolean", "true")
		add(w+"Standard", "string", r.std)
		add(w+"Channel", "unsignedInt", r.channel)
		add(w+"AutoChannelEnable", "boolean", "false")
		add(w+"PossibleChannels", "string", r.chans)
		add(w+"BeaconType", "string", "11i")
		add(w+"IEEE11iEncryptionModes", "string", "AESEncryption")
		add(w+"IEEE11iAuthenticationMode", "string", "PSKAuthentication")
		add(w+"KeyPassphrase", "string", r.pass)
		add(w+"PreSharedKey.1.KeyPassphrase", "string", r.pass)
		add(w+"X_LAB_RFBand", "string", r.band)
		add(w+"X_LAB_BandWidth", "string", r.width)
		n := 0
		for i, c := range phantomClients {
			if c.wlan != r.idx {
				continue
			}
			n++
			a := w + "AssociatedDevice." + strconv.Itoa(n) + "."
			add(a+"AssociatedDeviceMACAddress", "string", p.mac("host"+strconv.Itoa(i)))
			add(a+"AssociatedDeviceIPAddress", "string", "192.168.1."+strconv.Itoa(101+i))
			add(a+"AssociatedDeviceAuthenticationState", "boolean", "true")
			add(a+"X_LAB_HostName", "string", c.name)
			add(a+"X_LAB_SignalStrength", "int", strconv.Itoa(p.wifiSignal(c.signal)))
		}
		add(w+"TotalAssociations", "unsignedInt", strconv.Itoa(n))
	}

	add(ld+"Hosts.HostNumberOfEntries", "unsignedInt", strconv.Itoa(len(phantomClients)))
	for i, c := range phantomClients {
		h := ld + "Hosts.Host." + strconv.Itoa(i+1) + "."
		add(h+"HostName", "string", c.name)
		add(h+"IPAddress", "string", "192.168.1."+strconv.Itoa(101+i))
		add(h+"MACAddress", "string", p.mac("host"+strconv.Itoa(i)))
		add(h+"InterfaceType", "string", c.iface)
		add(h+"AddressSource", "string", "DHCP")
		add(h+"LeaseTimeRemaining", "int", "43200")
		add(h+"Active", "boolean", "true")
	}
}

// tr181Params exposes the same lab router in the TR-181 model: PPPoE in
// Device.PPP.Interface.N (N = PPPIndex) over a VLAN on the WAN Ethernet link
// (MACAddress only on the link, reached through LowerLayers), Wi-Fi split into
// Radio / SSID / AccessPoint (AccessPoint order differs from SSID order on
// purpose, so readers must follow SSIDReference), and Hosts.
func (p Phantom) tr181Params(add func(n, t, v string), ip string) {
	d := "Device."
	gw := ip[:strings.LastIndex(ip, ".")] + ".1"
	add(d+"Ethernet.LinkNumberOfEntries", "unsignedInt", "1")
	add(d+"Ethernet.Link.1.Enable", "boolean", "true")
	add(d+"Ethernet.Link.1.Status", "string", "Up")
	add(d+"Ethernet.Link.1.Name", "string", "wan0")
	add(d+"Ethernet.Link.1.MACAddress", "string", p.mac("wan"))
	add(d+"Ethernet.Link.1.LowerLayers", "string", "Device.Optical.Interface.1")
	add(d+"Ethernet.VLANTerminationNumberOfEntries", "unsignedInt", "1")
	add(d+"Ethernet.VLANTermination.1.Enable", "boolean", "true")
	add(d+"Ethernet.VLANTermination.1.Status", "string", "Up")
	add(d+"Ethernet.VLANTermination.1.VLANID", "unsignedInt", "100")
	add(d+"Ethernet.VLANTermination.1.LowerLayers", "string", "Device.Ethernet.Link.1")
	wanIf := "Device.Ethernet.VLANTermination.1"
	if p.Mode == "pppoe" {
		pp := d + "PPP.Interface." + strconv.Itoa(p.pppIndex()) + "."
		add(d+"PPP.InterfaceNumberOfEntries", "unsignedInt", "1")
		add(pp+"Enable", "boolean", "true")
		add(pp+"Status", "string", "Up")
		add(pp+"ConnectionStatus", "string", "Connected")
		add(pp+"Name", "string", "pppoe_internet")
		add(pp+"LowerLayers", "string", wanIf)
		add(pp+"Username", "string", "lab-"+strings.ToLower(p.ProductClass)+"@isp")
		add(pp+"Password", "string", "lab123")
		add(pp+"AuthenticationProtocol", "string", "CHAP")
		add(pp+"LastChange", "unsignedInt", strconv.FormatInt(p.wanUptime(), 10))
		add(pp+"LastConnectionError", "string", "ERROR_NONE")
		add(pp+"MaxMRUSize", "unsignedInt", "1492")
		add(pp+"IPCP.LocalIPAddress", "string", ip)
		add(pp+"IPCP.RemoteIPAddress", "string", gw)
		add(pp+"IPCP.DNSServers", "string", "1.1.1.1,8.8.8.8")
		add(pp+"PPPoE.SessionID", "unsignedInt", "4242")
		wanIf = strings.TrimSuffix(pp, ".")
	} else {
		add(d+"DHCPv4.ClientNumberOfEntries", "unsignedInt", "1")
		add(d+"DHCPv4.Client.1.Enable", "boolean", "true")
		add(d+"DHCPv4.Client.1.Interface", "string", "Device.IP.Interface.1")
		add(d+"DHCPv4.Client.1.IPAddress", "string", ip)
		add(d+"DHCPv4.Client.1.SubnetMask", "string", "255.255.255.0")
		add(d+"DHCPv4.Client.1.IPRouters", "string", gw)
		add(d+"DHCPv4.Client.1.DNSServers", "string", "1.1.1.1,8.8.8.8")
	}
	add(d+"IP.InterfaceNumberOfEntries", "unsignedInt", "2")
	add(d+"IP.Interface.1.Enable", "boolean", "true")
	add(d+"IP.Interface.1.Status", "string", "Up")
	add(d+"IP.Interface.1.Name", "string", "wan")
	add(d+"IP.Interface.1.LowerLayers", "string", wanIf)
	add(d+"IP.Interface.1.IPv4Address.1.IPAddress", "string", ip)
	add(d+"IP.Interface.1.IPv4Address.1.AddressingType", "string", map[bool]string{true: "IPCP", false: "DHCP"}[p.Mode == "pppoe"])
	add(d+"IP.Interface.2.Enable", "boolean", "true")
	add(d+"IP.Interface.2.Status", "string", "Up")
	add(d+"IP.Interface.2.Name", "string", "lan")
	add(d+"IP.Interface.2.IPv4Address.1.IPAddress", "string", "192.168.1.1")
	add(d+"IP.Interface.2.IPv4Address.1.SubnetMask", "string", "255.255.255.0")

	suffix := strings.ToUpper(p.Serial)
	if len(suffix) > 4 {
		suffix = suffix[len(suffix)-4:]
	}
	type radio struct{ band, std, width, chans, channel string }
	radios := map[int]radio{
		1: {"2.4GHz", "b,g,n,ax", "40MHz", "1-13", "6"},
		2: {"5GHz", "a,n,ac,ax", "80MHz", "36,40,44,48,149,153,157,161", "44"},
	}
	add(d+"WiFi.RadioNumberOfEntries", "unsignedInt", "2")
	for i := 1; i <= 2; i++ {
		r, w := radios[i], d+"WiFi.Radio."+strconv.Itoa(i)+"."
		add(w+"Enable", "boolean", "true")
		add(w+"Status", "string", "Up")
		add(w+"OperatingFrequencyBand", "string", r.band)
		add(w+"OperatingStandards", "string", r.std)
		add(w+"PossibleChannels", "string", r.chans)
		add(w+"Channel", "unsignedInt", r.channel)
		add(w+"AutoChannelEnable", "boolean", "false")
		add(w+"OperatingChannelBandwidth", "string", r.width)
	}
	type ssid struct {
		idx, radio, ap int
		name, pass     string
	}
	ssids := []ssid{
		{1, 1, 1, "LAB-" + suffix, "lab12345"},
		{2, 1, 3, "LAB-" + suffix + "-VISITANTE", "visitante123"},
		{5, 2, 2, "LAB-" + suffix + "-5G", "lab12345"},
	}
	add(d+"WiFi.SSIDNumberOfEntries", "unsignedInt", strconv.Itoa(len(ssids)))
	add(d+"WiFi.AccessPointNumberOfEntries", "unsignedInt", strconv.Itoa(len(ssids)))
	for _, s := range ssids {
		sp := d + "WiFi.SSID." + strconv.Itoa(s.idx) + "."
		add(sp+"Enable", "boolean", "true")
		add(sp+"Status", "string", "Up")
		add(sp+"SSID", "string", s.name)
		add(sp+"BSSID", "string", p.mac("wlan"+strconv.Itoa(s.idx)))
		add(sp+"MACAddress", "string", p.mac("wlan"+strconv.Itoa(s.idx)))
		add(sp+"LowerLayers", "string", "Device.WiFi.Radio."+strconv.Itoa(s.radio))
		ap := d + "WiFi.AccessPoint." + strconv.Itoa(s.ap) + "."
		add(ap+"Enable", "boolean", "true")
		add(ap+"Status", "string", "Enabled")
		add(ap+"SSIDReference", "string", strings.TrimSuffix(sp, "."))
		add(ap+"SSIDAdvertisementEnabled", "boolean", "true")
		add(ap+"Security.ModeEnabled", "string", "WPA2-Personal")
		add(ap+"Security.KeyPassphrase", "string", s.pass)
		n := 0
		for i, c := range phantomClients {
			if c.wlan != s.idx {
				continue
			}
			n++
			a := ap + "AssociatedDevice." + strconv.Itoa(n) + "."
			add(a+"MACAddress", "string", p.mac("host"+strconv.Itoa(i)))
			add(a+"AuthenticationState", "boolean", "true")
			add(a+"SignalStrength", "int", strconv.Itoa(p.wifiSignal(c.signal)))
		}
		add(ap+"AssociatedDeviceNumberOfEntries", "unsignedInt", strconv.Itoa(n))
	}

	add(d+"Hosts.HostNumberOfEntries", "unsignedInt", strconv.Itoa(len(phantomClients)))
	for i, c := range phantomClients {
		h := d + "Hosts.Host." + strconv.Itoa(i+1) + "."
		layer1 := "Device.Ethernet.Interface.1"
		if c.wlan != 0 {
			layer1 = "Device.WiFi.SSID." + strconv.Itoa(c.wlan)
		}
		add(h+"HostName", "string", c.name)
		add(h+"IPAddress", "string", "192.168.1."+strconv.Itoa(101+i))
		add(h+"PhysAddress", "string", p.mac("host"+strconv.Itoa(i)))
		add(h+"Layer1Interface", "string", layer1)
		add(h+"AddressSource", "string", "DHCP")
		add(h+"Active", "boolean", "true")
	}
}

// setValues stores the writable leaves of a SetParameterValues that exist in
// this ghost's tree. Anything else is ignored (never a Fault, see above).
func (p Phantom) setValues(rpc Node) {
	known := map[string]bool{}
	for _, pm := range p.params() {
		known[pm.Name] = true
	}
	phantomValues.Lock()
	defer phantomValues.Unlock()
	for _, s := range rpc.Child("ParameterList").Children {
		name, value := s.Value("Name"), s.Value("Value")
		if !known[name] || !writable(name) {
			continue
		}
		if phantomValues.m[p.id()] == nil {
			phantomValues.m[p.id()] = map[string]string{}
		}
		phantomValues.m[p.id()][name] = value
		// Wi-Fi password lives in two leaves (as on Huawei/ZTE): keep them in sync.
		if strings.HasSuffix(name, ".PreSharedKey.1.KeyPassphrase") {
			phantomValues.m[p.id()][strings.TrimSuffix(name, "PreSharedKey.1.KeyPassphrase")+"KeyPassphrase"] = value
		} else if strings.Contains(name, ".WLANConfiguration.") && strings.HasSuffix(name, ".KeyPassphrase") {
			phantomValues.m[p.id()][strings.TrimSuffix(name, "KeyPassphrase")+"PreSharedKey.1.KeyPassphrase"] = value
		}
	}
}

func (p Phantom) deviceID() string {
	return "<DeviceId><Manufacturer>" + esc(p.Manufacturer) + "</Manufacturer><OUI>" + esc(strings.ToUpper(p.OUI)) +
		"</OUI><ProductClass>" + esc(p.ProductClass) + "</ProductClass><SerialNumber>" + esc(p.Serial) + "</SerialNumber></DeviceId>"
}

func (p Phantom) inform(events []string) []byte {
	eventXML := fmt.Sprintf(`<Event soap-enc:arrayType="cwmp:EventStruct[%d]">`, len(events))
	for _, c := range events {
		eventXML += "<EventStruct><EventCode>" + esc(c) + "</EventCode><CommandKey></CommandKey></EventStruct>"
	}
	eventXML += "</Event>"
	body := "<cwmp:Inform>" + p.deviceID() + eventXML + "<MaxEnvelopes>1</MaxEnvelopes><CurrentTime>" +
		time.Now().UTC().Format(time.RFC3339) + "</CurrentTime><RetryCount>0</RetryCount>" + valuesXML(p.params()) + "</cwmp:Inform>"
	return Envelope(model.Token()[:12], body)
}

// handle answers a single ACS-initiated RPC. It always returns a SOAP body
// (never an error that would abort the session) and never emits a Fault for an
// unknown parameter, to keep the ghost from ever faulting ACS tasks.
func (p Phantom) handle(rpc Node) string {
	switch rpc.Name.Local {
	case "GetParameterValues":
		ps := p.params()
		names := rpc.Child("ParameterNames").Children
		out := []Parameter{}
		if len(names) == 0 {
			out = ps
		}
		for _, n := range names {
			match := false
			for _, pm := range ps {
				if pm.Name == n.Text || ((n.Text == "" || strings.HasSuffix(n.Text, ".")) && strings.HasPrefix(pm.Name, n.Text)) {
					out = append(out, pm)
					match = true
				}
			}
			if !match { // lenient: unknown leaf comes back empty instead of a Fault
				out = append(out, Parameter{Name: n.Text, Type: "string", Value: ""})
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return "<cwmp:GetParameterValuesResponse>" + valuesXML(out) + "</cwmp:GetParameterValuesResponse>"
	case "GetParameterNames":
		path := rpc.Value("ParameterPath")
		keys := []string{}
		for _, pm := range p.params() {
			if path == "" || strings.HasPrefix(pm.Name, path) {
				keys = append(keys, pm.Name)
			}
		}
		sort.Strings(keys)
		b := fmt.Sprintf(`<cwmp:GetParameterNamesResponse><ParameterList soap-enc:arrayType="cwmp:ParameterInfoStruct[%d]">`, len(keys))
		for _, k := range keys {
			b += "<ParameterInfoStruct><Name>" + esc(k) + "</Name><Writable>" + strconv.FormatBool(writable(k)) + "</Writable></ParameterInfoStruct>"
		}
		return b + "</ParameterList></cwmp:GetParameterNamesResponse>"
	case "SetParameterValues":
		p.setValues(rpc)
		return "<cwmp:SetParameterValuesResponse><Status>0</Status></cwmp:SetParameterValuesResponse>"
	case "GetParameterAttributes":
		return `<cwmp:GetParameterAttributesResponse><ParameterList soap-enc:arrayType="cwmp:ParameterAttributeStruct[0]"></ParameterList></cwmp:GetParameterAttributesResponse>`
	case "SetParameterAttributes":
		return "<cwmp:SetParameterAttributesResponse/>"
	case "AddObject":
		return "<cwmp:AddObjectResponse><InstanceNumber>1</InstanceNumber><Status>0</Status></cwmp:AddObjectResponse>"
	case "DeleteObject":
		return "<cwmp:DeleteObjectResponse><Status>0</Status></cwmp:DeleteObjectResponse>"
	case "Reboot":
		requestPhantomReboot(p.id())
		return "<cwmp:RebootResponse/>"
	case "FactoryReset":
		return "<cwmp:FactoryResetResponse/>"
	case "Download":
		return "<cwmp:DownloadResponse><Status>0</Status><StartTime>0001-01-01T00:00:00Z</StartTime><CompleteTime>0001-01-01T00:00:00Z</CompleteTime></cwmp:DownloadResponse>"
	case "GetRPCMethods":
		methods := []string{"GetRPCMethods", "GetParameterNames", "GetParameterValues", "SetParameterValues", "Reboot", "FactoryReset", "Download"}
		b := fmt.Sprintf(`<cwmp:GetRPCMethodsResponse><MethodList soap-enc:arrayType="xsd:string[%d]">`, len(methods))
		for _, v := range methods {
			b += "<string>" + v + "</string>"
		}
		return b + "</MethodList></cwmp:GetRPCMethodsResponse>"
	default:
		return faultXML(&Fault{9000, "Method not supported", ""})
	}
}

// session runs one full CWMP exchange: Inform → empty POST → handle each RPC.
// A fresh cookie jar per session is essential: GenieACS pins the CWMP session
// to a Set-Cookie on the InformResponse and rejects the follow-up POSTs (HTTP
// 400) if that cookie is not echoed back.
func (p Phantom) session(ctx context.Context, acsURL, user, pass string, events []string) error {
	jar, _ := cookiejar.New(nil)
	transport := &http.Transport{DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext, MaxIdleConnsPerHost: 1, ResponseHeaderTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: &digest.Transport{Username: user, Password: pass, Transport: transport, Jar: jar}, Jar: jar, Timeout: 90 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post := func(body []byte, firstRequest bool) ([]byte, error) {
		req, e := http.NewRequestWithContext(ctx, "POST", acsURL, bytes.NewReader(body))
		if e != nil {
			return nil, fmt.Errorf("URL ACS inválida")
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "text/xml; charset=utf-8")
			if firstRequest {
				req.Header.Set("SOAPAction", `""`)
			} else {
				req.Header["SOAPAction"] = []string{""}
			}
		}
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		res, e := client.Do(req)
		if e != nil {
			return nil, fmt.Errorf("transporte ACS: %v", e)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if res.StatusCode == 204 {
			return nil, nil
		}
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("ACS HTTP %d", res.StatusCode)
		}
		return b, nil
	}
	body, e := post(p.inform(events), true)
	if e != nil {
		return e
	}
	if _, rpc, e := Parse(body); e != nil || rpc.Name.Local != "InformResponse" {
		return fmt.Errorf("ACS não retornou InformResponse")
	}
	body, e = post(nil, false)
	if e != nil {
		return e
	}
	for round := 0; len(body) > 0 && round < 64; round++ {
		id, rpc, e := Parse(body)
		if e != nil {
			return fmt.Errorf("SOAP recebido inválido")
		}
		if rpc.Name.Local == "Fault" {
			return fmt.Errorf("ACS retornou Fault")
		}
		if body, e = post(Envelope(id, p.handle(rpc)), false); e != nil {
			return e
		}
	}
	return nil
}

// Phantoms drives all configured ghost CPEs alongside the real agent.
type Phantoms struct {
	Service *service.ConfigService
}

// List returns the configured ghosts (seeding the defaults on first ever run).
func (ph Phantoms) List() []Phantom {
	var list []Phantom
	if e := ph.Service.Store.Get(phantomStore, &list); e != nil {
		var seeded bool
		if ph.Service.Store.Get(phantomSeeded, &seeded); !seeded {
			d := DefaultPhantoms()
			ph.Service.Store.Put(phantomStore, d)
			ph.Service.Store.Put(phantomSeeded, true)
			return d
		}
		return nil
	}
	return list
}

func (ph Phantoms) Set(list []Phantom) error {
	if len(list) > MaxPhantoms {
		return fmt.Errorf("CPEs fantasma: máximo %d", MaxPhantoms)
	}
	seen := map[string]bool{}
	for i := range list {
		list[i].OUI = strings.ToUpper(strings.TrimSpace(list[i].OUI))
		if e := list[i].validate(); e != nil {
			return e
		}
		id := list[i].OUI + "-" + list[i].ProductClass + "-" + list[i].Serial
		if seen[id] {
			return fmt.Errorf("CPE fantasma duplicado: %s", id)
		}
		seen[id] = true
	}
	ph.Service.Store.Put(phantomSeeded, true)
	return ph.Service.Store.Put(phantomStore, list)
}

// Run informs every configured ghost on the real CWMP periodic interval. It is
// a no-op whenever CWMP is disabled. The first successful contact per ghost in
// this process sends 0 BOOTSTRAP + 1 BOOT so the ACS creates/greets the device;
// afterwards it sends 2 PERIODIC.
func (ph Phantoms) Run(ctx context.Context) {
	booted := map[string]bool{}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	next := time.Now()
	for {
		kicked := ""
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case kicked = <-phantomKick:
		}
		if kicked == "" && time.Now().Before(next) {
			continue
		}
		c, e := ph.Service.Store.Config()
		if kicked == "" {
			next = time.Now().Add(time.Duration(max(30, c.CWMP.Interval)) * time.Second)
		}
		if e != nil || !c.CWMP.Enabled || c.CWMP.URL == "" {
			continue
		}
		for _, p := range ph.List() {
			if p.Disabled { // turned off in the panel: let it age out to offline in the ACS
				p.pauseTraffic(time.Now())
				continue
			}
			id := p.id()
			if kicked != "" && id != kicked {
				continue
			}
			if at, ok := phantomRebootedAt(id); ok && time.Now().Before(at) {
				continue // still "rebooting": silent, like a powered-off CPE
			}
			events := []string{"2 PERIODIC"}
			if kicked != "" {
				events = []string{"6 CONNECTION REQUEST"}
			}
			rebootInform := phantomBootPending(id)
			if rebootInform {
				events = []string{"1 BOOT", "M Reboot"}
			}
			if !booted[id] {
				events = []string{"0 BOOTSTRAP", "1 BOOT"}
			}
			e := p.session(ctx, c.CWMP.URL, c.CWMP.Username, c.CWMP.Password, events)
			// The RPC may have been answered even if the session broke afterwards.
			if applyPhantomReboot(id, time.Now().Add(phantomRebootDelay)) {
				ph.Service.Store.Record("sessions", "FANTASMA", id, "reboot pedido pelo ACS")
				time.AfterFunc(phantomRebootDelay, func() {
					select {
					case phantomKick <- id:
					default: // queue busy: the next periodic Inform carries the boot events
					}
				})
			}
			if e != nil {
				ph.Service.Store.Record("sessions", "FANTASMA", id, "falha: "+e.Error())
				continue
			}
			if rebootInform {
				clearPhantomBootPending(id)
				ph.Service.Store.Record("sessions", "FANTASMA", id, "voltou do reboot")
			}
			if !booted[id] {
				booted[id] = true
				ph.Service.Store.Record("sessions", "FANTASMA", id, "registrado no ACS ("+p.Mode+")")
			}
		}
	}
}
