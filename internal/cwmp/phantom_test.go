package cwmp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestPhantomInformsWithDistinctIdentity(t *testing.T) {
	var mu sync.Mutex
	var informBody string
	step := 0
	// Minimal ACS: reply InformResponse, then one GetParameterValues, then end.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		switch {
		case strings.Contains(string(b), "cwmp:Inform>") == false && step == 0 && len(b) == 0:
			// empty POST before inform never happens; guard unused
			w.WriteHeader(204)
		case strings.Contains(string(b), "<cwmp:Inform>"):
			informBody = string(b)
			step = 1
			io.WriteString(w, string(Envelope("1", "<cwmp:InformResponse><MaxEnvelopes>1</MaxEnvelopes></cwmp:InformResponse>")))
		case step == 1:
			step = 2
			io.WriteString(w, string(Envelope("2", `<cwmp:GetParameterValues><ParameterNames soap-enc:arrayType="xsd:string[1]"><string>`+Root+`DeviceInfo.</string></ParameterNames></cwmp:GetParameterValues>`)))
		default:
			w.WriteHeader(204) // no more RPCs: end session
		}
	}))
	defer srv.Close()

	p := DefaultPhantoms()[0] // Huawei AX2 / pppoe
	if e := p.session(context.Background(), srv.URL, "", "", []string{"0 BOOTSTRAP", "1 BOOT"}); e != nil {
		t.Fatalf("phantom session failed: %v", e)
	}
	for _, want := range []string{"<OUI>001882</OUI>", "<ProductClass>AX2</ProductClass>", "<SerialNumber>LAB-AX2-0001</SerialNumber>", "<Manufacturer>Huawei</Manufacturer>", "0 BOOTSTRAP", "WANPPPConnection.1.ExternalIPAddress", "100.64."} {
		if !strings.Contains(informBody, want) {
			t.Fatalf("Inform missing %q\n%s", want, informBody)
		}
	}
	if strings.Contains(informBody, "WANIPConnection") {
		t.Fatal("pppoe phantom must not advertise WANIPConnection")
	}
}

func TestPhantomModesAndHandleAreLenient(t *testing.T) {
	ipoe := DefaultPhantoms()[1] // ZTE XCV / ipoe
	var hasIP bool
	for _, p := range ipoe.params() {
		if p.Name == Root+"WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.ExternalIPAddress" {
			if !strings.HasPrefix(p.Value, "100.64.") {
				t.Fatalf("ipoe external IP not in CGNAT range: %q", p.Value)
			}
			hasIP = true
		}
	}
	if !hasIP {
		t.Fatal("ipoe phantom missing WANIPConnection ExternalIPAddress")
	}
	// Unknown parameter must come back empty, never as a Fault (ACS-safety).
	_, rpc, e := Parse([]byte(Envelope("x", `<cwmp:GetParameterValues><ParameterNames soap-enc:arrayType="xsd:string[1]"><string>`+Root+`DeviceInfo.FakeLeaf</string></ParameterNames></cwmp:GetParameterValues>`)))
	if e != nil {
		t.Fatal(e)
	}
	body := ipoe.handle(rpc)
	if strings.Contains(body, "Fault") || !strings.Contains(body, "GetParameterValuesResponse") {
		t.Fatalf("handle should answer leniently, got: %s", body)
	}
}

func TestPhantomValidation(t *testing.T) {
	bad := []Phantom{
		{Manufacturer: "X", OUI: "ZZZZZZ", ProductClass: "P", Serial: "S", Mode: "pppoe"},
		{Manufacturer: "X", OUI: "001882", ProductClass: "P", Serial: "S", Mode: "wifi"},
		{Manufacturer: "", OUI: "001882", ProductClass: "P", Serial: "S", Mode: "ipoe"},
	}
	for i, p := range bad {
		if p.validate() == nil {
			t.Fatalf("invalid phantom %d accepted: %+v", i, p)
		}
	}
	for _, p := range DefaultPhantoms() {
		if e := p.validate(); e != nil {
			t.Fatalf("default phantom rejected: %v", e)
		}
	}
}

func TestPhantomPPPIndexAndSetParameterValues(t *testing.T) {
	base := Phantom{Manufacturer: "Lab", OUI: "AABBCC", ProductClass: "TWIN", Software: "1", Hardware: "1", Mode: "pppoe"}
	one, two := base, base
	one.Serial, two.Serial = "TWIN-PPP1", "TWIN-PPP2"
	two.PPPIndex = 2
	has := func(p Phantom, name string) (string, bool) {
		for _, pm := range p.params() {
			if pm.Name == name {
				return pm.Value, true
			}
		}
		return "", false
	}
	w1 := Root + "WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Username"
	w2 := Root + "WANDevice.1.WANConnectionDevice.1.WANPPPConnection.2.Username"
	if _, ok := has(one, w1); !ok {
		t.Fatal("ppp_index 0 must expose WANPPPConnection.1")
	}
	if _, ok := has(two, w1); ok {
		t.Fatal("ppp_index 2 must not expose WANPPPConnection.1")
	}
	if _, ok := has(two, w2); !ok {
		t.Fatal("ppp_index 2 must expose WANPPPConnection.2")
	}
	spv := `<cwmp:SetParameterValues><ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[3]">` +
		`<ParameterValueStruct><Name>` + w2 + `</Name><Value xsi:type="xsd:string">cliente@isp</Value></ParameterValueStruct>` +
		`<ParameterValueStruct><Name>` + w1 + `</Name><Value xsi:type="xsd:string">ignorado</Value></ParameterValueStruct>` +
		`<ParameterValueStruct><Name>` + Root + `DeviceInfo.SerialNumber</Name><Value xsi:type="xsd:string">x</Value></ParameterValueStruct>` +
		`</ParameterList><ParameterKey></ParameterKey></cwmp:SetParameterValues>`
	_, rpc, e := Parse([]byte(Envelope("s", spv)))
	if e != nil {
		t.Fatal(e)
	}
	if body := two.handle(rpc); !strings.Contains(body, "<Status>0</Status>") {
		t.Fatalf("SPV must succeed, got %s", body)
	}
	if v, _ := has(two, w2); v != "cliente@isp" {
		t.Fatalf("SPV not persisted: %q", v)
	}
	if _, ok := has(two, w1); ok {
		t.Fatal("SPV on a missing path must not create it")
	}
	if v, _ := has(two, Root+"DeviceInfo.SerialNumber"); v != "TWIN-PPP2" {
		t.Fatalf("read-only leaf changed: %q", v)
	}
	if v, _ := has(one, w1); v == "cliente@isp" {
		t.Fatal("SPV leaked to another phantom")
	}
}

func TestPhantomConnectionRequestURL(t *testing.T) {
	old := PhantomCRBase
	defer func() { PhantomCRBase = old }()
	p := Phantom{Manufacturer: "Lab", OUI: "aabbcc", ProductClass: "TWIN", Serial: "TWIN-PPP2", Mode: "pppoe"}
	PhantomCRBase = "http://172.24.0.1:7549/"
	want := "http://172.24.0.1:7549/AABBCC-TWIN-TWIN-PPP2"
	for _, pm := range p.params() {
		if pm.Name == MS+"ConnectionRequestURL" && pm.Value != want {
			t.Fatalf("CR URL = %q, want %q", pm.Value, want)
		}
	}
}

func TestPhantomExposesTreeSGPReads(t *testing.T) {
	p := Phantom{Manufacturer: "Lab", OUI: "AABBCC", ProductClass: "TWIN", Serial: "TWIN-PPP2", Mode: "pppoe", PPPIndex: 2}
	got := map[string]string{}
	for _, pm := range p.params() {
		got[pm.Name] = pm.Value
	}
	wan := Root + "WANDevice.1.WANConnectionDevice.1.WANPPPConnection.2"
	if got[Root+"WANDevice.1.WANCommonInterfaceConfig.Connection.1.ActiveConnectionServiceID"] != wan {
		t.Fatal("ActiveConnectionServiceID must point to the live PPP connection")
	}
	for _, leaf := range []string{".DefaultGateway", ".Uptime", ".MACAddress", ".Username", ".Password", ".ExternalIPAddress"} {
		if got[wan+leaf] == "" {
			t.Fatalf("missing %s", wan+leaf)
		}
	}
	for _, k := range []string{
		Root + "LANDevice.1.WLANConfiguration.1.SSID", Root + "LANDevice.1.WLANConfiguration.5.SSID",
		Root + "LANDevice.1.WLANConfiguration.2.SSID", Root + "LANDevice.1.Hosts.Host.1.HostName",
		Root + "LANDevice.1.WLANConfiguration.1.AssociatedDevice.1.X_LAB_SignalStrength",
	} {
		if got[k] == "" {
			t.Fatalf("missing %s", k)
		}
	}
	if !writable(Root+"LANDevice.1.WLANConfiguration.5.KeyPassphrase") || writable(Root+"LANDevice.1.Hosts.Host.1.HostName") {
		t.Fatal("writable() wrong for Wi-Fi/Hosts")
	}
}

func TestPhantomTR181Tree(t *testing.T) {
	p := Phantom{Manufacturer: "Lab", OUI: "02A181", ProductClass: "LAB181", Serial: "LAB-181-PPP2", Software: "1", Hardware: "1", Mode: "pppoe", PPPIndex: 2, DataModel: "tr181"}
	if e := p.validate(); e != nil {
		t.Fatal(e)
	}
	got := map[string]string{}
	for _, pm := range p.params() {
		if strings.HasPrefix(pm.Name, "InternetGatewayDevice.") {
			t.Fatalf("TR-181 ghost leaked a TR-098 leaf: %s", pm.Name)
		}
		got[pm.Name] = pm.Value
	}
	for _, name := range []string{"Device.DeviceInfo.SerialNumber", "Device.PPP.Interface.2.ConnectionStatus", "Device.PPP.Interface.2.IPCP.LocalIPAddress",
		"Device.Ethernet.Link.1.MACAddress", "Device.WiFi.Radio.2.OperatingFrequencyBand", "Device.WiFi.AccessPoint.2.Security.KeyPassphrase", "Device.Hosts.Host.1.PhysAddress"} {
		if _, ok := got[name]; !ok {
			t.Fatalf("missing %s", name)
		}
	}
	if _, ok := got["Device.PPP.Interface.1.Username"]; ok {
		t.Fatal("PPP must live only on the configured index")
	}
	if got["Device.WiFi.AccessPoint.2.SSIDReference"] != "Device.WiFi.SSID.5" {
		t.Fatalf("AccessPoint.2 must point to SSID.5, got %q", got["Device.WiFi.AccessPoint.2.SSIDReference"])
	}
	for _, w := range []string{"Device.PPP.Interface.2.Username", "Device.WiFi.SSID.1.SSID", "Device.WiFi.Radio.1.Channel", "Device.WiFi.AccessPoint.1.Security.KeyPassphrase"} {
		if !writable(w) {
			t.Fatalf("%s should be writable", w)
		}
	}
	if (Phantom{OUI: "02A181", Manufacturer: "x", ProductClass: "x", Serial: "x", Mode: "pppoe", DataModel: "tr999"}).validate() == nil {
		t.Fatal("invalid data_model accepted")
	}
}

func TestPhantomRebootResetsUptime(t *testing.T) {
	p := DefaultPhantoms()[0]
	id := p.id()
	t.Cleanup(func() {
		phantomReboots.Lock()
		delete(phantomReboots.requested, id)
		delete(phantomReboots.at, id)
		delete(phantomReboots.bootPending, id)
		phantomReboots.Unlock()
	})
	before := p.uptime()

	_, rpc, e := Parse([]byte(Envelope("r", "<cwmp:Reboot><CommandKey>k</CommandKey></cwmp:Reboot>")))
	if e != nil {
		t.Fatal(e)
	}
	if body := p.handle(rpc); !strings.Contains(body, "RebootResponse") {
		t.Fatalf("want RebootResponse, got %s", body)
	}
	// Like a real CPE, nothing changes until the session ends.
	if got := p.uptime(); got < before {
		t.Fatalf("uptime changed mid-session: %d < %d", got, before)
	}

	// Session ended; the ghost came back up 30 s ago.
	if !applyPhantomReboot(id, time.Now().Add(-30*time.Second)) {
		t.Fatal("reboot request was lost")
	}
	if got := p.uptime(); got < 29 || got > 31 {
		t.Fatalf("uptime after reboot = %d, want ~30", got)
	}
	if w := p.wanUptime(); w > p.uptime() {
		t.Fatalf("WAN uptime %d > box uptime %d", w, p.uptime())
	}
	if !phantomBootPending(id) {
		t.Fatal("next Inform must carry 1 BOOT + M Reboot")
	}
	if applyPhantomReboot(id, time.Now()) {
		t.Fatal("one Reboot RPC must apply only once")
	}
	if other := DefaultPhantoms()[1]; other.uptime() < 60 {
		t.Fatal("rebooting one ghost must not touch the others")
	}
}
