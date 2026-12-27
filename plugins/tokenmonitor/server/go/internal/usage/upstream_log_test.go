package usage

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// A device showing "Usage data unavailable" must leave a trace in the broker
// log: one line when upstream starts failing, one when it recovers.
func TestUpstreamFailuresAreLoggedOnce(t *testing.T) {
	stub := &stubFetcher{err: &RateLimitedError{RetryAfter: 600 * time.Second}}
	c := NewCache(30*time.Second, map[string]Fetcher{"x": stub})
	now := time.Unix(1_700_000_000, 0)
	c.now = func() time.Time { return now }
	var lines []string
	c.Logf = func(f string, a ...any) { lines = append(lines, fmt.Sprintf(f, a...)) }

	for i := 0; i < 3; i++ {
		_, _ = c.Get(context.Background(), "x")
		now = now.Add(601 * time.Second)
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "x") || !strings.Contains(lines[0], "10m0s") {
		t.Fatalf("want one line naming the provider and the wait, got %q", lines)
	}
	for port := 0; port < 3; port++ { // same kind, new text each time
		stub.err = fmt.Errorf("%w: port %d", ErrTransport, port)
		now = now.Add(31 * time.Second)
		_, _ = c.Get(context.Background(), "x")
	}
	if len(lines) != 2 {
		t.Fatalf("want one line for the transport errors, got %q", lines)
	}
	lines = lines[:1]
	stub.err = nil
	_, _ = c.Get(context.Background(), "x")
	now = now.Add(31 * time.Second)
	_, _ = c.Get(context.Background(), "x")
	if len(lines) != 2 || !strings.Contains(lines[1], "ok again") {
		t.Fatalf("want one recovery line, got %q", lines)
	}
}
