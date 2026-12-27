package mcp

import (
	"context"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
)

// Numbers past the wire type's range must clamp, not wrap: uint8(300) is 44, so
// "brightness 300" used to become 44 %, and autorotate 65537 became 1 s.
// Python and JS clamp the plain number; these are the same expectations.
func TestSetDevicePending_NumbersClampInsteadOfWrapping(t *testing.T) {
	r := wifiTestRegistry(t, nil)
	req := mcp.CallToolRequest{}
	req.Params.Name = "tokenmonitor_set_device_pending"
	req.Params.Arguments = map[string]any{
		"device_id": wifiTestID,
		"br_day":    float64(300), "br_night": float64(256), "vol": float64(257),
		"autorotate_interval_s": float64(65537), "pet_species": float64(256),
	}
	res, err := handleSetDevicePending(Deps{Registry: r})(context.Background(), req)
	if err != nil || res.IsError {
		t.Fatalf("err=%v res=%s", err, resultText(t, res))
	}
	dev, err := r.Load(wifiTestID)
	if err != nil {
		t.Fatal(err)
	}
	p := dev.Pending
	if p.BrDay == nil || *p.BrDay != 100 || p.BrNight == nil || *p.BrNight != 100 || p.Vol == nil || *p.Vol != 100 {
		t.Errorf("br_day=%d br_night=%d vol=%d, want 100/100/100", deref8(p.BrDay), deref8(p.BrNight), deref8(p.Vol))
	}
	if p.AutorotateIntervalS == nil || *p.AutorotateIntervalS != 300 {
		t.Error("autorotate_interval_s is not 300")
	}
	if p.PetSpecies == nil || *p.PetSpecies != 9 {
		t.Errorf("pet_species = %d, want 9", deref8(p.PetSpecies))
	}
}

func TestSetDevicePending_NegativeNumbersClampToTheFloor(t *testing.T) {
	r := wifiTestRegistry(t, nil)
	req := mcp.CallToolRequest{}
	req.Params.Name = "tokenmonitor_set_device_pending"
	req.Params.Arguments = map[string]any{
		"device_id": wifiTestID, "autorotate_interval_s": float64(-5), "pet_species": float64(-1),
	}
	if res, err := handleSetDevicePending(Deps{Registry: r})(context.Background(), req); err != nil || res.IsError {
		t.Fatalf("err=%v res=%v", err, res)
	}
	dev, _ := r.Load(wifiTestID)
	if v := *dev.Pending.AutorotateIntervalS; v != 1 {
		t.Errorf("autorotate_interval_s = %d, want 1", v)
	}
	if v := *dev.Pending.PetSpecies; v != 0 {
		t.Errorf("pet_species = %d, want 0", v)
	}
}

func deref8(p *uint8) int {
	if p == nil {
		return -1
	}
	return int(*p)
}
