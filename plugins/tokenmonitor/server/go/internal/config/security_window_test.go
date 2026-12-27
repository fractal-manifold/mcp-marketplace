package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A signed request stays acceptable for 2 x skew (its timestamp may sit a full
// skew in the future), so a nonce forgotten earlier than that can be replayed.
// Same table as the JS and Python config tests.
func TestLoad_NonceTTLCoversTheTimestampWindow(t *testing.T) {
	for _, c := range []struct{ skew, ttl, wantSkew, wantTTL int }{
		{60, 300, 60, 300},
		{60, 30, 60, 120},
		{600, 300, 600, 1200},
		{0, 300, 60, 300},
		{-5, 0, 60, 300},
		{60, -1, 60, 300},
	} {
		t.Run(fmt.Sprintf("skew=%d,ttl=%d", c.skew, c.ttl), func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "c.toml")
			src := fmt.Sprintf("[auth]\npsk_passphrase = \"long-enough-secret\"\n\n[security]\nmax_timestamp_skew_seconds = %d\nnonce_cache_ttl_seconds = %d\n", c.skew, c.ttl)
			if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Security.MaxTimestampSkewSeconds != c.wantSkew || cfg.Security.NonceCacheTTLSeconds != c.wantTTL {
				t.Errorf("skew=%d ttl=%d, want %d/%d", cfg.Security.MaxTimestampSkewSeconds,
					cfg.Security.NonceCacheTTLSeconds, c.wantSkew, c.wantTTL)
			}
		})
	}
}
