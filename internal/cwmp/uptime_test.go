package cwmp

import (
	"strconv"
	"testing"
	"time"
)

func TestUpTimeResetsOnLogicalReboot(t *testing.T) {
	m := testModel(t)
	// No recorded reboot: UpTime is the host OS uptime (large, > 1 day here).
	base := param(t, m, Root+"DeviceInfo.UpTime")
	if n, _ := strconv.ParseInt(base, 10, 64); n <= 0 {
		t.Fatalf("baseline UpTime not positive: %q", base)
	}
	// A logical reboot 5 s ago must shrink UpTime to ~5 s, well below the host uptime.
	if e := m.Service.Store.Put(RebootTimeKey, time.Now().Unix()-5); e != nil {
		t.Fatal(e)
	}
	v, _ := strconv.ParseInt(param(t, m, Root+"DeviceInfo.UpTime"), 10, 64)
	if v < 4 || v > 15 {
		t.Fatalf("UpTime after reboot = %d, want ~5", v)
	}
	// A reboot timestamp in the future (clock skew) is ignored; fall back to OS uptime.
	m.Service.Store.Put(RebootTimeKey, time.Now().Unix()+3600)
	baseN, _ := strconv.ParseInt(base, 10, 64)
	fallback, _ := strconv.ParseInt(param(t, m, Root+"DeviceInfo.UpTime"), 10, 64)
	if fallback < baseN || fallback > baseN+3 {
		t.Fatalf("future reboot time should fall back to OS uptime (~%d), got %d", baseN, fallback)
	}
}
