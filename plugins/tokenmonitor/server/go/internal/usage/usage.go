// Package usage fetches per-provider Claude Code / Codex / Gemini usage
// directly from each provider's upstream API and exposes a single uniform
// shape over HTTP at /usage/{claude,codex,gemini}. The firmware uses one
// parser instead of three reverse-engineered ones.
//
// Wire format is documented in compat/USAGE_WIRE.md.
package usage

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// Snapshot is the cross-provider shape the broker serves. Field names
// match the JSON wire format byte-for-byte; the firmware already parses
// these in gemini_client.c.
type Snapshot struct {
	SessionPct             float64 `json:"session_pct"`
	WeeklyPct              float64 `json:"weekly_pct"`
	DesignPct              float64 `json:"design_pct"`
	DesignPresent          bool    `json:"design_present"`
	SessionResetETASeconds uint32  `json:"session_reset_eta_seconds"`
	WeeklyResetETASeconds  uint32  `json:"weekly_reset_eta_seconds"`
	DesignResetETASeconds  uint32  `json:"design_reset_eta_seconds"`
	SessionWindowSeconds   uint32  `json:"session_window_seconds"`
	WeeklyWindowSeconds    uint32  `json:"weekly_window_seconds"`
	Tier                   string  `json:"tier"`
	FetchedAtUnix          int64   `json:"fetched_at_unix"`
	StaleSeconds           uint32  `json:"stale_seconds"`
	// Degraded is true when the broker reached the provider but the quota
	// sub-RPC failed, so the *Pct fields are placeholders (typically 0). The
	// device renders "usage unavailable" on that provider's card instead of
	// trusting the 0%. omitempty → emitted only when true (compat/USAGE_WIRE.md).
	Degraded bool `json:"degraded,omitempty"`
	// Slots is the optional per-card override surfaced by Gemini (and
	// reserved for any future provider with N model-scoped buckets). When
	// non-empty, the firmware ignores SessionPct/WeeklyPct/DesignPct and
	// uses these entries instead. See compat/USAGE_WIRE.md.
	//
	// No omitempty, and MarshalJSON below substitutes a nil slice with an
	// empty array, so the field always serialises as "slots": [] (never
	// omitted, never null) — byte-for-byte parity with the py/js brokers,
	// which always emit "slots": [].
	Slots []Slot `json:"slots"`
}

// MarshalJSON renders Snapshot with a guaranteed non-null "slots" field:
// a nil Slots slice becomes [] rather than null. Mirrors py/js, which
// always emit "slots": []. The alias type avoids infinite recursion.
func (s Snapshot) MarshalJSON() ([]byte, error) {
	type alias Snapshot
	a := alias(s)
	if a.Slots == nil {
		a.Slots = []Slot{}
	}
	return json.Marshal(a)
}

// Slot is one entry in Snapshot.Slots. The firmware caps the rendered
// count at 3 to match the dashboard's fixed card slots.
type Slot struct {
	Label            string  `json:"label"`
	Pct              float64 `json:"pct"`
	WindowSeconds    uint32  `json:"window_seconds"`
	ResetETASeconds  uint32  `json:"reset_eta_seconds"`
}

// sessionWeeklySlots builds the standard two-card slot layout (Session +
// Weekly) that the device renders with broker-supplied labels — the same
// path Antigravity uses. Providers append their own extra slots (e.g.
// Claude's "Fable") after these. The legacy session_/weekly_/design_ wire
// fields stay populated alongside for older firmware that ignores slots.
func sessionWeeklySlots(s Snapshot) []Slot {
	return []Slot{
		{Label: "Session", Pct: s.SessionPct, WindowSeconds: s.SessionWindowSeconds, ResetETASeconds: s.SessionResetETASeconds},
		{Label: "Weekly", Pct: s.WeeklyPct, WindowSeconds: s.WeeklyWindowSeconds, ResetETASeconds: s.WeeklyResetETASeconds},
	}
}

// Provider names served at /usage/{name}.
const (
	ProviderClaude      = "claude"
	ProviderCodex       = "codex"
	ProviderAntigravity = "antigravity"
	// ProviderGemini is the DEPRECATED pre-rename wire string for the
	// Antigravity provider (Google retired the Gemini CLI 2026-06-18).
	// Deployed firmware still polls /usage/gemini and signs that exact
	// path, so the broker keeps it as an alias: CanonicalProvider maps it
	// to ProviderAntigravity AFTER the HMAC check, never before.
	ProviderGemini = "gemini"
)

// CanonicalProvider folds the deprecated "gemini" wire alias onto the
// canonical "antigravity" provider key used for cache/fetcher lookup. Call
// it only AFTER verifying the request signature against the original path.
func CanonicalProvider(p string) string {
	if p == ProviderGemini {
		return ProviderAntigravity
	}
	return p
}

// Standardised errors. The broker maps these to HTTP statuses; tests
// assert on the sentinel rather than the message.
var (
	ErrCredsMissing  = errors.New("usage: creds file missing")
	ErrTokenExpired  = errors.New("usage: token expired, refresh on laptop")
	ErrUnauthorized  = errors.New("usage: upstream rejected token")
	ErrRateLimited   = errors.New("usage: upstream rate limited")
	ErrUpstream      = errors.New("usage: upstream non-2xx")
	ErrTransport     = errors.New("usage: transport error")
	ErrParseUpstream = errors.New("usage: cannot parse upstream response")
	ErrNotImpl       = errors.New("usage: provider not implemented")
	ErrDisabled      = errors.New("usage: provider disabled in tokenmonitor.toml")
)

// RateLimitedError carries the Retry-After hint when upstream answered 429.
type RateLimitedError struct {
	RetryAfter time.Duration
}

func (e *RateLimitedError) Error() string { return ErrRateLimited.Error() }
func (e *RateLimitedError) Unwrap() error { return ErrRateLimited }

// Fetcher is what every provider implementation provides. The cache calls
// Fetch when its entry is stale; the broker never calls a Fetcher directly.
type Fetcher interface {
	Fetch(ctx context.Context) (Snapshot, error)
}

// Cache memoises one Snapshot per provider with a per-entry TTL. When an
// entry is stale the cache calls Fetch synchronously in the calling
// goroutine — there are very few clients (one device on the LAN), so the
// extra goroutine bookkeeping isn't worth it. On upstream failure, the
// cache returns the last good Snapshot with updated StaleSeconds and the
// underlying error, leaving the broker to decide whether to surface 502
// or keep serving the stale value.
type Cache struct {
	ttl       time.Duration
	now       func() time.Time
	fetchers  map[string]Fetcher
	mu        sync.Mutex
	entries   map[string]entry
	cooldowns map[string]time.Time   // provider -> until (429 back-off)
	inFlights map[string]chan result // per-provider singleflight
	// results holds the outcome of the most recent in-flight fetch per
	// provider, published just before its channel is closed. Closing a
	// channel wakes ALL waiters (a buffered send only reaches one), so the
	// waiters read the shared result from here instead of off the channel.
	results map[string]result
	// Logf reports a provider starting to fail upstream and recovering. The
	// device only says "Usage data unavailable"; this is where the reason is.
	// Set before the first Get; nil = silent.
	Logf    func(format string, args ...any)
	failing map[string]string // provider -> kind of error already logged
}

// errKind names the class of err. The text will not do to tell a new problem
// from the same one: a transport error carries a different port every time.
func errKind(err error) string {
	for _, k := range []error{ErrCredsMissing, ErrTokenExpired, ErrUnauthorized, ErrRateLimited,
		ErrTransport, ErrUpstream, ErrParseUpstream} {
		if errors.Is(err, k) {
			return k.Error()
		}
	}
	return "other"
}

// logOutcome logs err once per provider until its kind changes or it clears.
// Caller holds mu.
func (c *Cache) logOutcome(provider string, err error) {
	kind := ""
	if err != nil {
		kind = errKind(err)
	}
	if kind == c.failing[provider] {
		return
	}
	c.failing[provider] = kind
	if c.Logf == nil {
		return
	}
	if err == nil {
		c.Logf("usage: %s: upstream ok again", provider)
	} else if until, ok := c.cooldowns[provider]; ok && until.After(c.now()) {
		c.Logf("usage: %s: %s, not asking again for %s", provider, err, until.Sub(c.now()).Round(time.Second))
	} else {
		c.Logf("usage: %s: %s", provider, err)
	}
}

type entry struct {
	snap     Snapshot
	fetched  time.Time
	lastErr  error
	hasValue bool
}

type result struct {
	snap Snapshot
	err  error
}

// NewCache wires the provider Fetchers under a TTL. ttl=0 forces a fetch
// on every call; useful for tests.
func NewCache(ttl time.Duration, fetchers map[string]Fetcher) *Cache {
	return &Cache{
		ttl:       ttl,
		now:       time.Now,
		fetchers:  fetchers,
		entries:   make(map[string]entry, len(fetchers)),
		cooldowns: make(map[string]time.Time),
		inFlights: make(map[string]chan result),
		results:   make(map[string]result),
		failing:   make(map[string]string),
	}
}

// Get returns a Snapshot for `provider`, refreshing from upstream if the
// cached entry is older than the TTL. On upstream error, returns the
// stale value (if any) with StaleSeconds updated AND the error; callers
// must decide whether stale-with-error is acceptable. If no value has
// ever been cached, returns (zero, err).
func (c *Cache) Get(ctx context.Context, provider string) (Snapshot, error) {
	f, ok := c.fetchers[provider]
	if !ok {
		return Snapshot{}, ErrNotImpl
	}

	c.mu.Lock()
	e, hadValue := c.entries[provider], false
	hadValue = e.hasValue
	if hadValue && c.now().Sub(e.fetched) < c.ttl {
		snap := e.snap
		snap.StaleSeconds = uint32(c.now().Sub(e.fetched) / time.Second)
		c.mu.Unlock()
		return snap, nil
	}

	// 429 back-off: while upstream told us to wait (Retry-After), do NOT
	// re-hit it on every poll — that is what turns a transient rate-limit
	// into a persistent one. Serve the last snapshot stale-200 if we have
	// one, else surface RateLimited with the remaining wait.
	if until, ok := c.cooldowns[provider]; ok && c.now().Before(until) {
		if hadValue {
			snap := e.snap
			snap.StaleSeconds = uint32(c.now().Sub(e.fetched) / time.Second)
			c.mu.Unlock()
			return snap, nil
		}
		remaining := until.Sub(c.now())
		c.mu.Unlock()
		return Snapshot{}, &RateLimitedError{RetryAfter: remaining}
	}

	// Singleflight: if a fetch for this provider is already in flight,
	// wait for its broadcast instead of issuing a duplicate request.
	if ch, busy := c.inFlights[provider]; busy {
		c.mu.Unlock()
		select {
		case <-ch: // closed by the leader once results[provider] is published
			c.mu.Lock()
			res := c.results[provider]
			c.mu.Unlock()
			return res.snap, res.err
		case <-ctx.Done():
			return Snapshot{}, ctx.Err()
		}
	}
	ch := make(chan result) // used only as a broadcast signal via close
	c.inFlights[provider] = ch
	c.mu.Unlock()

	snap, err := f.Fetch(ctx)
	now := c.now()

	c.mu.Lock()
	delete(c.inFlights, provider)
	var res result
	if err == nil {
		// A degraded snapshot (Fetch succeeded but a quota sub-RPC failed)
		// still replaces last-good in the cache; the Degraded marker travels
		// with it so the device sees "usage unavailable" rather than a stale-
		// looking 0%.
		snap.FetchedAtUnix = now.Unix()
		snap.StaleSeconds = 0
		c.entries[provider] = entry{snap: snap, fetched: now, hasValue: true}
		delete(c.cooldowns, provider)
		res = result{snap: snap}
	} else if hadValue {
		// Return the previous good value with bumped stale_seconds AND
		// the error, so the broker can pick between "serve stale" and
		// "propagate". The cached entry itself stays untouched so the
		// next request can still serve it until it ages out.
		stale := e.snap
		stale.StaleSeconds = uint32(now.Sub(e.fetched) / time.Second)
		// Track the last error for visibility but don't overwrite the
		// snapshot — a transient 502 shouldn't poison the cache.
		e.lastErr = err
		c.entries[provider] = e
		res = result{snap: stale, err: err}
	} else {
		res = result{snap: snap, err: err}
	}
	// Arm the 429 back-off. Honor Retry-After (clamped to [.., 1h]); default
	// 60s when upstream gave no hint.
	if err != nil {
		var rl *RateLimitedError
		if errors.As(err, &rl) {
			d := rl.RetryAfter
			if d <= 0 {
				d = 60 * time.Second
			} else if d > time.Hour {
				d = time.Hour
			}
			c.cooldowns[provider] = now.Add(d)
		}
	}
	c.logOutcome(provider, err)
	c.results[provider] = res
	c.mu.Unlock()
	close(ch) // wake every waiter; they read c.results under the lock
	return res.snap, res.err
}

// AntigravityFetcher returns the cached AntigravityFetcher when one is
// wired up, for the broker's per-device override path. Returns (nil, false)
// when Antigravity is disabled or wired with a different fetcher (tests).
func (c *Cache) AntigravityFetcher() (*AntigravityFetcher, bool) {
	f, ok := c.fetchers[ProviderAntigravity]
	if !ok {
		return nil, false
	}
	gf, ok := f.(*AntigravityFetcher)
	return gf, ok
}

// Providers returns the names registered with this cache, in stable order.
// Used by the broker to mount /usage/{name} routes.
func (c *Cache) Providers() []string {
	out := make([]string, 0, len(c.fetchers))
	for k := range c.fetchers {
		out = append(out, k)
	}
	return out
}
