package spend

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// A failed price download must not pin the fallback table for the whole TTL.
func TestPricingRetriesSoonAfterFailedFetch(t *testing.T) {
	calls, up := 0, false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if !up {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"claude-x":{"input_cost_per_token":0.000001,"output_cost_per_token":0.000002}}`))
	}))
	defer srv.Close()
	p := NewPricing(srv.URL, filepath.Join(t.TempDir(), "c.json"), 24, nil)
	t0 := time.Unix(1_800_000_000, 0)
	if s := p.Table(context.Background(), t0).Source; s != "fallback" {
		t.Fatalf("source = %q", s)
	}
	up = true
	if s := p.Table(context.Background(), t0.Add(5*time.Minute)).Source; s != "fallback" || calls != 1 {
		t.Fatalf("retried inside the backoff: source=%q calls=%d", s, calls)
	}
	if s := p.Table(context.Background(), t0.Add(11*time.Minute)).Source; s != "litellm" {
		t.Fatalf("after the backoff source = %q, want litellm", s)
	}
	p.Table(context.Background(), t0.Add(3*time.Hour))
	if calls != 2 {
		t.Fatalf("a good table must last the TTL; calls = %d", calls)
	}
}
