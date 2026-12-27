package registry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wifiDev = "ab12cd34"

func wifiReg(t *testing.T) (*Registry, string) {
	t.Helper()
	dir := t.TempDir()
	r, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Register(wifiDev, ConfigPayload{PSKHex: strings.Repeat("ab", 32), City: "Madrid"}); err != nil {
		t.Fatal(err)
	}
	return r, dir
}

func stage(t *testing.T, r *Registry, upd ConfigPayload) *Device {
	t.Helper()
	dev, err := r.SetPending(wifiDev, upd)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

func promote(t *testing.T, r *Registry, v uint32) *Device {
	t.Helper()
	if ok, err := r.MaybePromote(wifiDev, v, false); err != nil || !ok {
		t.Fatalf("promote v%d: ok=%v err=%v", v, ok, err)
	}
	dev, err := r.Load(wifiDev)
	if err != nil {
		t.Fatal(err)
	}
	return dev
}

// A network the device was sent to once is history, not configuration. Re-sending
// it with every later change pulls a device that has since moved (the user picked
// another network on its screen) back to the old one because somebody edited the
// city.
func TestSetPending_DoesNotResendAppliedWiFi(t *testing.T) {
	r, _ := wifiReg(t)
	dev := stage(t, r, ConfigPayload{WiFiSSID: "Office", WiFiPass: "officepass"})
	if dev.Pending.WiFiSSID != "Office" || dev.Pending.WiFiPass != "officepass" {
		t.Fatalf("pending = %+v", dev.Pending)
	}
	dev = promote(t, r, dev.Pending.Version)
	if dev.Active.WiFiSSID != "Office" || dev.Active.WiFiPass != "" {
		t.Fatalf("active after promote = %q/%q", dev.Active.WiFiSSID, dev.Active.WiFiPass)
	}

	dev = stage(t, r, ConfigPayload{City: "Paris"})
	if dev.Pending == nil {
		t.Fatal("city change staged nothing")
	}
	if dev.Pending.WiFiSSID != "" || dev.Pending.WiFiPass != "" {
		t.Errorf("city change carries the old network %q", dev.Pending.WiFiSSID)
	}

	// The record still says which network the device was last sent to.
	dev = promote(t, r, dev.Pending.Version)
	if dev.Active.City != "Paris" || dev.Active.WiFiSSID != "Office" {
		t.Errorf("active = city %q ssid %q, want Paris/Office", dev.Active.City, dev.Active.WiFiSSID)
	}
}

// A WiFi change the device has not taken yet must survive a later amendment.
func TestSetPending_KeepsUnappliedWiFi(t *testing.T) {
	r, _ := wifiReg(t)
	stage(t, r, ConfigPayload{WiFiSSID: "Office", WiFiPass: "officepass"})
	dev := stage(t, r, ConfigPayload{City: "Paris"})
	if dev.Pending.WiFiSSID != "Office" || dev.Pending.WiFiPass != "officepass" || dev.Pending.City != "Paris" {
		t.Errorf("pending = %q/%q city %q", dev.Pending.WiFiSSID, dev.Pending.WiFiPass, dev.Pending.City)
	}
}

// Not carrying the SSID must not make an unchanged update look like a change:
// that would hand out a version, and a device round trip, for nothing.
func TestSetPending_NoOpMakesNoVersionWithWiFiActive(t *testing.T) {
	r, _ := wifiReg(t)
	dev := stage(t, r, ConfigPayload{WiFiSSID: "Office", WiFiPass: "officepass"})
	promote(t, r, dev.Pending.Version)
	if dev = stage(t, r, ConfigPayload{City: "Madrid"}); dev.Pending != nil {
		t.Errorf("a no-op staged v%d", dev.Pending.Version)
	}
}

// Asking for the network on record is a real change once the device reports it
// has moved elsewhere (somebody picked another one on its screen).
func TestSetPending_RecordedWiFiAfterDeviceMoved(t *testing.T) {
	r, _ := wifiReg(t)
	dev := stage(t, r, ConfigPayload{WiFiSSID: "Home", WiFiPass: "homepass"})
	promote(t, r, dev.Pending.Version)

	report := func(ssids ...string) {
		t.Helper()
		known := []KnownNetwork{}
		for _, s := range ssids {
			known = append(known, KnownNetwork{SSID: s, Verified: true})
		}
		if _, err := r.ReportSettings(wifiDev, ReportedSettings{WiFiKnown: known}); err != nil {
			t.Fatal(err)
		}
	}
	report("Home", "Office")
	if dev = stage(t, r, ConfigPayload{WiFiSSID: "Home"}); dev.Pending != nil {
		t.Errorf("already on it, yet staged v%d", dev.Pending.Version)
	}
	report("Office", "Home")
	if dev = stage(t, r, ConfigPayload{WiFiSSID: "Home"}); dev.Pending == nil || dev.Pending.WiFiSSID != "Home" {
		t.Errorf("switch back to the recorded network was not staged: %+v", dev.Pending)
	}
}

// Load is reached by unauthenticated requests naming any device id.
func TestLoad_UnknownDeviceLeavesNoLock(t *testing.T) {
	r, dir := wifiReg(t)
	if _, err := r.Load("deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if _, _, err := r.PSKsFor("deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("PSKsFor err = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deadbeef.toml.lock")); !os.IsNotExist(err) {
		t.Errorf("lock file created for an unknown device (stat err = %v)", err)
	}
}

// Whatever reaches the store, a save must never replace a readable record with
// one the next load cannot parse: the PSK would go with it.
func TestSave_UnreadableRecordIsRefused(t *testing.T) {
	r, dir := wifiReg(t)
	path := filepath.Join(dir, wifiDev+".toml")
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetSerial(wifiDev, "CWM-S1\xff", ""); err == nil {
		t.Error("a serial with an invalid byte was saved without error")
	}
	if _, err := r.Load(wifiDev); err != nil {
		t.Errorf("record no longer loads: %v", err)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Error("the refused save changed the file")
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("a refused save left its temp file behind")
	}
}

func TestSave_ControlCharactersRoundTrip(t *testing.T) {
	r, _ := wifiReg(t)
	want := "a\x01b\x02c\x7f\x1f\"'\\\n\td"
	stage(t, r, ConfigPayload{WiFiSSID: want, WiFiPass: "pw"})
	dev, err := r.Load(wifiDev)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Pending.WiFiSSID != want {
		t.Errorf("ssid = %q, want %q", dev.Pending.WiFiSSID, want)
	}
}
