package broker

import (
	"encoding/hex"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/fractal-manifold/tokenmonitor-mcp/internal/auth"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/registry"
)

// X-Tmon-Serial / -Sku / -Fw-Version are outside the HMAC, so anyone on the path
// can set them on a validly signed poll. What they carry goes into the device's
// record next to its PSK: only the documented charset may.
func TestDeviceSync_ReportedHeadersAreCharsetChecked(t *testing.T) {
	ts, reg := newDeviceSyncServer(t)
	psk := mustHex(t, 32)
	if _, err := reg.Register(syncTestID, registry.ConfigPayload{PSKHex: psk}); err != nil {
		t.Fatal(err)
	}
	key, _ := hex.DecodeString(psk)
	sync := func(serial, sku, fw string) *registry.Device {
		t.Helper()
		now, nonce := strconv.FormatInt(time.Now().Unix(), 10), mustHex(t, 16)
		path := "/device/" + syncTestID + "/sync"
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		for k, v := range map[string]string{
			"X-Tmon-Timestamp": now, "X-Tmon-Nonce": nonce,
			"X-Tmon-Signature":      auth.ComputeSignature(key, "GET", path, now, nonce, syncTestID, "1"),
			"X-Tmon-Device":         syncTestID,
			"X-Tmon-Config-Version": "1",
			"X-Tmon-Serial":         serial, "X-Tmon-Sku": sku, "X-Tmon-Fw-Version": fw,
		} {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("sync = %d", resp.StatusCode)
		}
		dev, err := reg.Load(syncTestID)
		if err != nil {
			t.Fatalf("record no longer loads: %v", err)
		}
		return dev
	}
	check := func(dev *registry.Device, serial, sku, fw string) {
		t.Helper()
		if dev.SerialNumber != serial || dev.HWSku != sku || dev.Active.FirmwareVersion != fw {
			t.Errorf("got %q/%q/%q, want %q/%q/%q", dev.SerialNumber, dev.HWSku,
				dev.Active.FirmwareVersion, serial, sku, fw)
		}
	}

	check(sync("DEV-"+syncTestID, "S1", "1.0.4-dev.20261220"), "DEV-"+syncTestID, "S1", "1.0.4-dev.20261220")
	check(sync("CWM-\xff", "S\xff", "1.0\xff"), "DEV-"+syncTestID, "S1", "1.0.4-dev.20261220")
	check(sync("a b", "S1;x", "1.0 <x>"), "DEV-"+syncTestID, "S1", "1.0.4-dev.20261220")
	// Each header stands alone: a bad SKU does not cost a good serial.
	check(sync("CWM-S1-MAD-2601-000001-7", "S\xff", "1.0.5"), "CWM-S1-MAD-2601-000001-7", "S1", "1.0.5")
	check(sync("012345678901234567890123456789012", "S1", "0123456789.0123456789.0123456789"),
		"CWM-S1-MAD-2601-000001-7", "S1", "1.0.5")
}
