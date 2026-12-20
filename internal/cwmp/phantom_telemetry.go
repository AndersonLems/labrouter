package cwmp

import (
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"
)

// PhantomTelemetry defines independent synthetic gauges and WAN rates.
// No traffic, radio, optical hardware or other host resources are used.
type PhantomTelemetry struct {
	DownloadMbps  float64 `json:"download_mbps"`
	UploadMbps    float64 `json:"upload_mbps"`
	CPUPercent    int     `json:"cpu_percent"`
	MemoryMiB     int     `json:"memory_mib"`
	MemoryPercent int     `json:"memory_percent"`
	OpticalRXDBm  float64 `json:"optical_rx_dbm"`
	OpticalTXDBm  float64 `json:"optical_tx_dbm"`
	WiFiDBm       int     `json:"wifi_dbm"`
}

func defaultPhantomTelemetry() PhantomTelemetry {
	return PhantomTelemetry{
		DownloadMbps: 25, UploadMbps: 5, CPUPercent: 20,
		MemoryMiB: 256, MemoryPercent: 40,
		OpticalRXDBm: -19, OpticalTXDBm: 2, WiFiDBm: -48,
	}
}

func (p Phantom) telemetryConfig() PhantomTelemetry {
	if p.Telemetry == nil {
		return defaultPhantomTelemetry()
	}
	return *p.Telemetry
}

func (c PhantomTelemetry) validate() error {
	checks := []struct {
		name            string
		value, min, max float64
	}{
		{"download_mbps", c.DownloadMbps, 0, 10000},
		{"upload_mbps", c.UploadMbps, 0, 10000},
		{"cpu_percent", float64(c.CPUPercent), 0, 100},
		{"memory_mib", float64(c.MemoryMiB), 1, 16384},
		{"memory_percent", float64(c.MemoryPercent), 0, 100},
		{"optical_rx_dbm", c.OpticalRXDBm, -50, 10},
		{"optical_tx_dbm", c.OpticalTXDBm, -50, 15},
		{"wifi_dbm", float64(c.WiFiDBm), -100, 0},
	}
	for _, v := range checks {
		if math.IsNaN(v.value) || math.IsInf(v.value, 0) || v.value < v.min || v.value > v.max {
			return fmt.Errorf("telemetria: %s deve estar entre %g e %g", v.name, v.min, v.max)
		}
	}
	return nil
}

// Separate state per phantom. Accumulate using elapsed time and the previous
// rate, not uptime*currentRate: editing a profile must not jump the counter.
type phantomCounters struct {
	at, boot         time.Time
	rx, tx           float64
	download, upload float64
}

var phantomTraffic = struct {
	sync.Mutex
	m map[string]phantomCounters
}{m: map[string]phantomCounters{}}

func (p Phantom) trafficAt(now time.Time) (uint64, uint64) {
	cfg := p.telemetryConfig()
	id := p.id()
	boot, _ := phantomRebootedAt(id)
	phantomTraffic.Lock()
	defer phantomTraffic.Unlock()
	s, ok := phantomTraffic.m[id]
	if !ok || !s.boot.Equal(boot) {
		s = phantomCounters{at: now, boot: boot}
	}
	if elapsed := now.Sub(s.at).Seconds(); elapsed > 0 {
		s.rx += elapsed * s.download * 125000
		s.tx += elapsed * s.upload * 125000
		s.at = now
	}
	s.download, s.upload = cfg.DownloadMbps, cfg.UploadMbps
	phantomTraffic.m[id] = s
	return uint64(s.rx), uint64(s.tx)
}

// Stop accumulating after observing a CPE disabled in the phantom runner.
func (p Phantom) pauseTraffic(now time.Time) {
	p.trafficAt(now)
	phantomTraffic.Lock()
	defer phantomTraffic.Unlock()
	s := phantomTraffic.m[p.id()]
	s.download, s.upload = 0, 0
	phantomTraffic.m[p.id()] = s
}

// The two simulated stations retain their original 13 dB difference, while
// allowing the overall coverage condition to be changed per CPE.
func (p Phantom) wifiSignal(original int) int {
	return max(-100, min(0, p.telemetryConfig().WiFiDBm+original+48))
}

func (p Phantom) telemetryParams(add func(n, t, v string)) {
	cfg := p.telemetryConfig()
	rx, tx := p.trafficAt(time.Now())
	root := Root
	if p.DataModel == "tr181" {
		root = "Device."
	}
	add(root+"DeviceInfo.ProcessStatus.CPUUsage", "unsignedInt", strconv.Itoa(cfg.CPUPercent))
	total := uint64(cfg.MemoryMiB) * 1024
	free := total * uint64(100-cfg.MemoryPercent) / 100
	add(root+"DeviceInfo.MemoryStatus.Total", "unsignedInt", strconv.FormatUint(total, 10))
	add(root+"DeviceInfo.MemoryStatus.Free", "unsignedInt", strconv.FormatUint(free, 10))
	rxOpt := strconv.FormatInt(int64(math.Round(cfg.OpticalRXDBm*1000)), 10)
	txOpt := strconv.FormatInt(int64(math.Round(cfg.OpticalTXDBm*1000)), 10)
	if p.DataModel == "tr181" {
		add(root+"IP.Interface.1.Stats.BytesReceived", "unsignedLong", strconv.FormatUint(rx, 10))
		add(root+"IP.Interface.1.Stats.BytesSent", "unsignedLong", strconv.FormatUint(tx, 10))
		if p.Mode == "pppoe" {
			wan := root + "PPP.Interface." + strconv.Itoa(p.pppIndex()) + ".Stats."
			add(wan+"BytesReceived", "unsignedLong", strconv.FormatUint(rx, 10))
			add(wan+"BytesSent", "unsignedLong", strconv.FormatUint(tx, 10))
		}
		add(root+"Optical.InterfaceNumberOfEntries", "unsignedInt", "1")
		add(root+"Optical.Interface.1.Enable", "boolean", "true")
		add(root+"Optical.Interface.1.Status", "string", "Up")
		add(root+"Optical.Interface.1.OpticalSignalLevel", "int", rxOpt)
		add(root+"Optical.Interface.1.TransmitOpticalLevel", "int", txOpt)
	} else {
		wd := root + "WANDevice.1."
		wan := wd + "WANConnectionDevice.1.WANIPConnection.1.Stats."
		if p.Mode == "pppoe" {
			wan = wd + "WANConnectionDevice.1.WANPPPConnection." + strconv.Itoa(p.pppIndex()) + ".Stats."
		}
		add(wd+"WANCommonInterfaceConfig.TotalBytesReceived", "unsignedLong", strconv.FormatUint(rx, 10))
		add(wd+"WANCommonInterfaceConfig.TotalBytesSent", "unsignedLong", strconv.FormatUint(tx, 10))
		add(wan+"EthernetBytesReceived", "unsignedLong", strconv.FormatUint(rx, 10))
		add(wan+"EthernetBytesSent", "unsignedLong", strconv.FormatUint(tx, 10))
		// TR-098 has no common optical-power path across vendors. Explicit
		// lab extension with the same milli-dBm convention as TR-181.
		add(wd+"X_LAB_OpticalInterfaceConfig.RXPower", "int", rxOpt)
		add(wd+"X_LAB_OpticalInterfaceConfig.TXPower", "int", txOpt)
		add(wd+"X_LAB_OpticalInterfaceConfig.Unit", "string", "milli-dBm")
	}
}
