package broker

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/fractal-manifold/tokenmonitor-mcp/internal/auth"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/spend"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/state"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/usage"
)

type slowUsage struct{ d time.Duration }

func (s slowUsage) Fetch(context.Context) (usage.Snapshot, error) {
	time.Sleep(s.d)
	return usage.Snapshot{Tier: "slow"}, nil
}

type slowSpend struct{ d time.Duration }

func (s slowSpend) Fetch(context.Context, time.Time) (spend.Snapshot, error) {
	time.Sleep(s.d)
	return spend.Snapshot{Currency: "USD"}, nil
}

// /usage and /spend may take longer than the server-wide WriteTimeout, so they
// must extend their own write deadline or the finished answer is thrown away.
func TestSlowProviderAnswerOutlivesServerWriteTimeout(t *testing.T) {
	cfg := newTestConfig(t, "/nonexistent")
	const slow = 400 * time.Millisecond
	mux := NewMux(cfg, auth.NewNonceCache(time.Minute), state.New(), log.New(io.Discard, "", 0), nil, nil,
		usage.NewCache(time.Minute, map[string]usage.Fetcher{"claude": slowUsage{slow}}),
		spend.NewCache(time.Minute, map[string]spend.Fetcher{"claude": slowSpend{slow}}), nil)
	ts := httptest.NewUnstartedServer(mux)
	ts.Config.WriteTimeout = 100 * time.Millisecond
	ts.Start()
	defer ts.Close()
	for i, path := range []string{"/usage/claude", "/spend/claude"} {
		nonce := []string{"0123456789abcdef0123456789abcde0", "0123456789abcdef0123456789abcde1"}[i]
		req := signedGet(cfg.PSK(), ts.URL, path, nonce)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Errorf("%s: status=%d body=%q err=%v", path, resp.StatusCode, body, err)
		}
	}
}

func signedGet(psk []byte, base, path, nonce string) *http.Request {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, _ := http.NewRequest("GET", base+path, nil)
	req.Header.Set("X-Tmon-Timestamp", ts)
	req.Header.Set("X-Tmon-Nonce", nonce)
	req.Header.Set("X-Tmon-Signature", auth.ComputeSignature(psk, "GET", path, ts, nonce, "", ""))
	return req
}
