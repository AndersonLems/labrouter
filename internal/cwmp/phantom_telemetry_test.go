package cwmp

import (
	"math"
	"testing"
	"time"
)

func TestPhantomTelemetryCounters(t *testing.T) {
	p := DefaultPhantoms()[0]
	p.Serial = "LAB-TRAFFIC-A"
	c := defaultPhantomTelemetry()
	c.DownloadMbps, c.UploadMbps = 80, 16
	p.Telemetry = &c
	other := p
	other.Serial = "LAB-TRAFFIC-B"
	now := time.Now()
	if rx, tx := p.trafficAt(now); rx != 0 || tx != 0 {
		t.Fatalf("initial counters = %d/%d", rx, tx)
	}
	if rx, tx := p.trafficAt(now.Add(10 * time.Second)); rx != 100000000 || tx != 20000000 {
		t.Fatalf("10 seconds at 80/16 Mbps = %d/%d bytes", rx, tx)
	}
	if rx, tx := other.trafficAt(now.Add(10 * time.Second)); rx != 0 || tx != 0 {
		t.Fatalf("counters leaked to another CPE: %d/%d", rx, tx)
	}
	c.DownloadMbps, c.UploadMbps = 160, 0
	if rx, tx := p.trafficAt(now.Add(10 * time.Second)); rx != 100000000 || tx != 20000000 {
		t.Fatalf("editing rates jumped counters: %d/%d", rx, tx)
	}
	if rx, tx := p.trafficAt(now.Add(15 * time.Second)); rx != 200000000 || tx != 20000000 {
		t.Fatalf("new rate was not accumulated: %d/%d", rx, tx)
	}
	requestPhantomReboot(p.id())
	if !applyPhantomReboot(p.id(), now.Add(16*time.Second)) {
		t.Fatal("missing reboot")
	}
	if rx, tx := p.trafficAt(now.Add(16 * time.Second)); rx != 0 || tx != 0 {
		t.Fatalf("reboot did not reset counters: %d/%d", rx, tx)
	}
}

func TestPhantomTelemetryParameters(t *testing.T) {
	for _, model := range []string{"tr098", "tr181"} {
		for _, mode := range []string{"pppoe", "ipoe"} {
			t.Run(model+"/"+mode, func(t *testing.T) {
				p := DefaultPhantoms()[0]
				p.Serial, p.DataModel, p.Mode, p.PPPIndex = "LAB-"+model+"-"+mode, model, mode, 2
				c := defaultPhantomTelemetry()
				c.CPUPercent, c.MemoryPercent, c.MemoryMiB = 95, 75, 256
				c.OpticalRXDBm, c.OpticalTXDBm, c.WiFiDBm = -29.5, 2.1, -70
				p.Telemetry = &c
				want := map[string]string{}
				root := Root
				if model == "tr181" {
					root = "Device."
					want[root+"Optical.Interface.1.OpticalSignalLevel"] = "-29500"
					want[root+"Optical.Interface.1.TransmitOpticalLevel"] = "2100"
					want[root+"WiFi.AccessPoint.1.AssociatedDevice.1.SignalStrength"] = "-70"
					want[root+"IP.Interface.1.Stats.BytesReceived"] = "0"
					if mode == "pppoe" {
						want[root+"PPP.Interface.2.Stats.BytesReceived"] = "0"
					}
				} else {
					wd := root + "WANDevice.1."
					want[wd+"X_LAB_OpticalInterfaceConfig.RXPower"] = "-29500"
					want[wd+"X_LAB_OpticalInterfaceConfig.TXPower"] = "2100"
					want[wd+"WANCommonInterfaceConfig.TotalBytesReceived"] = "0"
					want[root+"LANDevice.1.WLANConfiguration.1.AssociatedDevice.1.X_LAB_SignalStrength"] = "-70"
					if mode == "pppoe" {
						want[wd+"WANConnectionDevice.1.WANPPPConnection.2.Stats.EthernetBytesReceived"] = "0"
					} else {
						want[wd+"WANConnectionDevice.1.WANIPConnection.1.Stats.EthernetBytesReceived"] = "0"
					}
				}
				want[root+"DeviceInfo.ProcessStatus.CPUUsage"] = "95"
				want[root+"DeviceInfo.MemoryStatus.Total"] = "262144"
				want[root+"DeviceInfo.MemoryStatus.Free"] = "65536"
				got := map[string]string{}
				for _, param := range p.params() {
					if _, duplicate := got[param.Name]; duplicate {
						t.Fatalf("duplicate parameter: %s", param.Name)
					}
					got[param.Name] = param.Value
				}
				for path, expected := range want {
					if value, exists := got[path]; !exists || value != expected {
						t.Errorf("%s = %q, want %q", path, value, expected)
					}
				}
			})
		}
	}
}

func TestPhantomTelemetryValidation(t *testing.T) {
	p := DefaultPhantoms()[0]
	for _, bad := range []func(*PhantomTelemetry){
		func(c *PhantomTelemetry) { c.DownloadMbps = -1 },
		func(c *PhantomTelemetry) { c.UploadMbps = math.Inf(1) },
		func(c *PhantomTelemetry) { c.CPUPercent = 101 },
		func(c *PhantomTelemetry) { c.MemoryMiB = 0 },
		func(c *PhantomTelemetry) { c.MemoryPercent = -1 },
		func(c *PhantomTelemetry) { c.OpticalRXDBm = math.NaN() },
		func(c *PhantomTelemetry) { c.OpticalTXDBm = 16 },
		func(c *PhantomTelemetry) { c.WiFiDBm = -101 },
	} {
		cfg := defaultPhantomTelemetry()
		bad(&cfg)
		p.Telemetry = &cfg
		if p.validate() == nil {
			t.Errorf("invalid telemetry accepted: %+v", cfg)
		}
	}
	p.Telemetry = nil
	if err := p.validate(); err != nil {
		t.Fatalf("legacy phantom without telemetry: %v", err)
	}
}
