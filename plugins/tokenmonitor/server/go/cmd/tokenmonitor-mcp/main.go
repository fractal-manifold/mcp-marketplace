// tokenmonitor-mcp serves OAuth credentials to the TokenMonitor device.
//
// Default mode is an MCP stdio adapter. Every live adapter holds a renewable
// session lease and ensures one detached broker daemon exists. The daemon is a
// cross-runtime singleton and exits after the last session lease disappears.
//
// Flags:
//
//	--daemon   Session-owned broker daemon; exits when no MCP sessions remain.
//	--persistent-daemon
//	           Explicit always-on broker for systemd/advanced installations.
//	--once     Validate that the credentials file is readable + not expired,
//	           print a one-line summary, and exit. Useful for smoke tests.
//	--status   Probe the local broker (if any) for a status JSON dump.
//	--config   Path to tokenmonitor.toml (default: ~/.config/tokenmonitor/tokenmonitor.toml,
//	           with fallback to service.toml for legacy installations).
//	--version  Print version and exit.
//	--probe    Report the runtime ("go") plus version to stderr and exit
//	           0 if this binary is healthy enough for the launcher to
//	           dispatch to it. Used by tokenmonitor-mcp-launcher (POSIX sh) to
//	           pick between the Go, Python and JS impls.
package main

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"

	"github.com/fractal-manifold/tokenmonitor-mcp/internal/auth"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/broker"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/config"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/creds"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/logbuf"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/mcp"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/mdns"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/ota"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/panelgen"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/registry"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/serial"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/sessionlife"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/spend"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/state"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/updatecheck"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/usage"
	"github.com/fractal-manifold/tokenmonitor-mcp/internal/usbprov"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	configPath := flag.String("config", "", "Path to tokenmonitor.toml (default: ~/.config/tokenmonitor/tokenmonitor.toml)")
	daemonMode := flag.Bool("daemon", false, "Session-owned broker daemon — exits after the last MCP lease")
	persistentDaemon := flag.Bool("persistent-daemon", false, "Explicit always-on broker (does not stop when sessions end)")
	onceMode := flag.Bool("once", false, "Validate credentials file and exit")
	statusMode := flag.Bool("status", false, "Probe local broker and print status JSON")
	logsMode := flag.Bool("logs", false, "Tail firmware logs from the running broker (Ctrl-C to stop)")
	logsTail := flag.Int("logs-tail", 50, "How many backlog lines to print before following live (with --logs)")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	probeFlag := flag.Bool("probe", false, "Report runtime+version on stderr and exit 0 (used by tokenmonitor-mcp-launcher)")
	flag.Parse()

	if *versionFlag {
		fmt.Println(Version)
		return
	}
	if *probeFlag {
		// Launcher convention: stderr only; stdout stays clean. Format
		// is "<runtime> <version>" so the launcher can use it to
		// disambiguate which impl answered.
		fmt.Fprintf(os.Stderr, "go %s\n", Version)
		return
	}

	cfg, cfgErr := config.Load(*configPath)
	if cfgErr != nil {
		// Every mode but stdio MCP has a human reading stderr, so a broken
		// config stays fatal there. In MCP mode exiting is the worst possible
		// response: the client never sees `initialize`, drops the server from
		// the session, and the user is told nothing. Start degraded instead —
		// tools up, broker down (see runMCP).
		if *onceMode || *statusMode || *logsMode || *daemonMode || *persistentDaemon {
			fmt.Fprintf(os.Stderr, "config: %v\n", cfgErr)
			os.Exit(2)
		}
		cfg = config.Unusable()
	}

	// All log output goes to stderr (stdio MCP reserves stdout for
	// JSON-RPC). We also tee into a small ring buffer so the
	// tokenmonitor_recent_logs tool has something to return.
	logs := logbuf.New(200)
	logger := log.New(io.MultiWriter(os.Stderr, logs), "tokenmonitor-mcp ", log.LstdFlags|log.Lmicroseconds)

	// A partially-loaded config still serves, but the user has to be told which
	// of their settings are not in effect — otherwise "it works" quietly means
	// "it works, ignoring half of what you wrote".
	if s := cfg.Salvaged(); len(s) > 0 {
		logger.Printf("config: loaded with %d section(s) ignored: %s", len(s)-1, strings.Join(s, "; "))
	}

	for _, w := range cfg.Warnings() {
		logger.Printf("config: %s", w)
	}

	switch {
	case *onceMode:
		os.Exit(runOnce(cfg))
	case *statusMode:
		os.Exit(runStatus(cfg))
	case *logsMode:
		os.Exit(runLogs(cfg, *logsTail))
	case *daemonMode || *persistentDaemon:
		os.Exit(runDaemon(cfg, logger, logs, *persistentDaemon))
	default:
		os.Exit(runMCP(cfg, cfgErr, *configPath, logger, logs))
	}
}

func addrOf(cfg *config.Config) string {
	return net.JoinHostPort(cfg.Server.Bind, strconv.Itoa(cfg.Server.Port))
}

// openRegistry opens the per-device store under
// ~/.config/tokenmonitor/devices/. A failure is logged but does
// not abort the broker — the legacy global-PSK path still works without
// it, and the next /credentials call from a registered device will 401
// instead of brick-flashing a working setup.
func openRegistry(logger *log.Logger) *registry.Registry {
	reg, err := registry.New(config.DevicesPath())
	if err != nil {
		logger.Printf("registry: %v (per-device control plane disabled)", err)
		return nil
	}
	return reg
}

func runOnce(cfg *config.Config) int {
	c, err := creds.Load(cfg.OAuthPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "creds: %v\n", err)
		return 1
	}
	if c.IsExpired(time.Now()) {
		fmt.Fprintf(os.Stderr, "creds: expired at %s\n", c.ExpiresAtISO())
		return 1
	}
	fmt.Printf("creds OK (expires_at=%s)\n", c.ExpiresAtISO())
	return 0
}

func runDaemon(cfg *config.Config, logger *log.Logger, logs *logbuf.Buffer, persistent bool) int {
	lock, acquired, err := sessionlife.AcquireDaemonLock()
	if err != nil {
		logger.Printf("daemon singleton: %v", err)
		return 1
	}
	if !acquired {
		logger.Printf("daemon singleton: another broker daemon is already running")
		return 0
	}
	defer lock.Close()

	addr := addrOf(cfg)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Printf("listen %s: %v", addr, err)
		return 1
	}
	st := state.New()
	st.SetRole(state.RoleLeader)
	st.EnableShared()

	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(signalCtx)
	defer cancel()
	if !persistent {
		go sessionlife.Monitor(ctx, cancel, logger.Printf)
	}

	fwBuf, fwLogs, serialCtrl, stopTailer := startFirmwareTailer(ctx, cfg, logger)
	defer stopTailer()
	// Serial-lease table: followers ask this leader to yield the USB port.
	lease := usbprov.NewLeaseManager(serialCtrl, 0)

	reg := openRegistry(logger)
	mdnsPub := startMDNS(ctx, cfg, reg, st, logger)
	defer mdnsPub.Close()
	// Custom-panel generators: leader-scoped (daemon mode is always the
	// leader). No-op when [panel.command] is unconfigured.
	stopPanel := startPanelGenerators(ctx, cfg, reg, logger)
	defer stopPanel()
	// Pull-OTA poller: leader-only by construction (daemon mode is always
	// the leader). Self-exits immediately when [ota] is not configured.
	go ota.Run(ctx, cfg, reg, logger)
	// Broker self-version check: what /sync, health and status advertise as
	// "broker outdated".
	go updatecheck.Run(ctx, Version, st, logger)
	usageCache := buildUsageCache(cfg, logger)
	spendCache := buildSpendCache(cfg, logger)
	if err := broker.Serve(ctx, ln, cfg, st, logger, fwLogs, reg, usageCache, spendCache, lease); err != nil {
		logger.Printf("broker: %v", err)
		return 1
	}
	_, _ = logs, fwBuf // retained for symmetry / future diagnostics
	return 0
}

// startMDNS launches the broker advertisement. Returns a non-nil
// *mdns.Publisher even on failure so the caller can defer Close
// unconditionally. Loopback binds and registry-less setups both yield
// the no-op publisher.
//
// Both call sites are leader-scoped by construction — only the process that
// owns the bound port should be answering "I'm the broker" on the LAN — so
// the idle watchdog inside never fires on a follower that serves nothing.
func startMDNS(ctx context.Context, cfg *config.Config, reg *registry.Registry, st *state.State, logger *log.Logger) *mdns.Publisher {
	if reg == nil {
		return &mdns.Publisher{}
	}
	p, err := mdns.Start(ctx, cfg.Server.Bind, cfg.Server.Port, reg, st.LastRequestAt, logger)
	if err != nil {
		logger.Printf("mdns: %v (broker discovery disabled)", err)
		return &mdns.Publisher{}
	}
	return p
}

// buildUsageCache wires the per-provider Fetchers into a *usage.Cache.
// Each provider is opt-in via [provider].enabled in tokenmonitor.toml — Claude is
// always wired (it's the primary use case), Codex and Gemini only when
// the user explicitly enabled them. Returns nil when no provider is
// enabled, which makes broker /usage/* answer 503 with a clear message.
func buildUsageCache(cfg *config.Config, logger *log.Logger) *usage.Cache {
	fetchers := map[string]usage.Fetcher{}
	fetchers[usage.ProviderClaude] = &usage.ClaudeFetcher{OAuthPath: cfg.OAuthPath()}
	if cfg.Codex.Enabled {
		fetchers[usage.ProviderCodex] = &usage.CodexFetcher{AuthPath: cfg.CodexAuthPath()}
	}
	if cfg.Antigravity.Enabled {
		// The Antigravity quota probe reads agy's consumer token from the OS
		// keyring (the old creds_path/projects_path files are no longer used).
		fetchers[usage.ProviderAntigravity] = &usage.AntigravityFetcher{
			KeyringService: cfg.Antigravity.KeyringService,
			Models:         cfg.AntigravityModels(),
		}
	}
	ttl := time.Duration(cfg.Usage.CacheTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	logger.Printf("usage: providers=%v cache_ttl=%s", keysOf(fetchers), ttl)
	c := usage.NewCache(ttl, fetchers)
	c.Logf = logger.Printf
	return c
}

// buildSpendCache wires the per-provider local-log spend fetchers into a
// *spend.Cache. Claude is always wired; Codex/Gemini follow their
// [provider].enabled flag, matching buildUsageCache. Returns nil when
// [spend].enabled is false, which makes /spend/* answer 501.
func buildSpendCache(cfg *config.Config, logger *log.Logger) *spend.Cache {
	return spend.BuildCache(spend.SpendConfig{
		Enabled:            cfg.Spend.Enabled,
		CacheTTLSeconds:    cfg.Spend.CacheTTLSeconds,
		ClaudeProjects:     cfg.ClaudeProjectsPath(),
		CodexSessions:      cfg.CodexSessionsPath(),
		AntigravityConv:    cfg.AntigravityConvPath(),
		ClaudeCredsPath:    cfg.OAuthPath(),
		CodexAuthPath:      cfg.CodexAuthPath(),
		CodexEnabled:       cfg.Codex.Enabled,
		AntigravityEnabled: cfg.Antigravity.Enabled,
		PricingURL:         cfg.Pricing.URL,
		PricingCachePath:   cfg.PricingCachePath(),
		PricingTTLHours:    cfg.Pricing.TTLHours,
	}, logger)
}

func keysOf(m map[string]usage.Fetcher) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// startFirmwareTailer creates the firmware logbuf and (if configured)
// launches the USB-CDC tailer in a background goroutine. The returned
// FirmwareLogSource is what the broker mux serves on /firmware-logs.
// stopTailer is a no-op when the tailer is disabled; otherwise it cancels
// the goroutine's context.
// The returned SerialController is the lease manager's owner of the port: the
// live tailer when a serial device is configured, else a NopController (every
// port is "already free", so a lease Grant never has to suspend anything).
func startFirmwareTailer(ctx context.Context, cfg *config.Config, logger *log.Logger) (*logbuf.Buffer, broker.FirmwareLogSource, usbprov.SerialController, func()) {
	size := cfg.Serial.Lines
	if size <= 0 {
		size = 2000
	}
	buf := logbuf.New(size)
	if cfg.Serial.Device == "" {
		return buf, broker.NewFirmwareLogs(buf, func() bool { return false }), usbprov.NopController{}, func() {}
	}
	tailer := &serial.Tailer{
		Device: cfg.Serial.Device,
		Writer: buf,
		Logger: logger,
	}
	tailCtx, cancel := context.WithCancel(ctx)
	go tailer.Run(tailCtx)
	return buf, broker.NewFirmwareLogs(buf, tailer.Connected), tailer, cancel
}

// startPanelGenerators launches the leader-scoped custom-panel generator
// supervisor (a no-op when [panel.command] is unconfigured). The returned
// stop func blocks until every child process has exited. Mirrors
// startFirmwareTailer so main() can wire it into both the --daemon path and
// the leader callback. reg may be nil; we hand panelgen a genuinely nil
// interface in that case (never a typed-nil *registry.Registry).
func startPanelGenerators(ctx context.Context, cfg *config.Config, reg *registry.Registry, logger *log.Logger) func() {
	var dl panelgen.DeviceLister
	if reg != nil {
		dl = reg
	}
	return panelgen.Start(ctx, cfg, dl, logger)
}

// runMCP is a lightweight per-client stdio adapter. Broker work lives only in
// the detached session-owned daemon; the lease keeps that daemon alive for as
// long as this Codex/Claude/Agy CLI or UI connection exists.
func runMCP(cfg *config.Config, cfgErr error, configPath string, logger *log.Logger, logs *logbuf.Buffer) int {
	st := state.New()
	st.SetRole(state.RoleFollower)

	// Do not intercept SIGTERM in the stdio adapter: ServeStdio has no context
	// parameter, so swallowing the default signal would leave a dead client with
	// a hung MCP process. Normal EOF removes the lease cleanly; a hard kill is
	// recovered by the daemon's stale-lease timeout.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Broker self-version check: is a newer plugin/broker release published?
	// Runs in every process (not leader-scoped) so both the MCP tools and the
	// broker /sync handler read a populated verdict. Best-effort — never blocks.
	go updatecheck.Run(ctx, Version, st, logger)

	// Every live MCP connection counts toward daemon lifetime, even when this
	// particular adapter loaded a broken config. A degraded session must not
	// start a daemon with invented credentials, but it must keep an already
	// healthy daemon (started by another CLI/UI) alive until the session closes.
	lease, leaseErr := sessionlife.NewLease()
	if leaseErr != nil {
		logger.Printf("sessions: create lease: %v", leaseErr)
	} else {
		defer lease.Close()
	}

	if cfgErr != nil {
		// Degraded start: tools up so the user can be told what is wrong, but
		// no broker. The config we are holding is invented (config.Unusable),
		// so serving devices with it would answer every signed request with
		// the wrong key — worse than not answering at all. It also must never
		// win leader election and displace a healthy peer that CAN serve.
		logger.Printf("config: %v", cfgErr)
		logger.Printf("config: starting degraded — MCP tools only, broker NOT started. " +
			"Fix the config and restart; run tokenmonitor_health for details.")
	} else if lease != nil {
		go sessionlife.Supervise(ctx, configPath, logger.Printf)
	}

	mcpSrv := mcp.NewServer(mcp.Deps{
		Cfg:       cfg,
		State:     st,
		Logs:      logs,
		Registry:  openRegistry(logger),
		Version:   Version,
		ConfigErr: cfgErr,
	})
	if err := mcpserver.ServeStdio(mcpSrv); err != nil && !errors.Is(err, context.Canceled) {
		logger.Printf("mcp stdio: %v", err)
	}
	cancel()
	return 0
}

// runStatus performs a signed GET against the local broker and reports
// what it sees. Three outcomes:
//   - 200            → another process is the leader (we'd be follower)
//   - connection err → no broker is running on the port
//   - other          → broker running but rejecting us (e.g. wrong PSK)
//
// Output is a single-line JSON to stdout for easy scripting.
func runStatus(cfg *config.Config) int {
	addr := addrOf(cfg)
	host := cfg.Server.Bind
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	url := "http://" + net.JoinHostPort(host, strconv.Itoa(cfg.Server.Port)) + "/credentials"

	// Random like any other request's: a fixed one is a replay the second time.
	var nb [16]byte
	_, _ = cryptorand.Read(nb[:])
	nonce := hex.EncodeToString(nb[:])
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := auth.ComputeSignature(cfg.PSK(), "GET", "/credentials", ts, nonce, "", "")

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-Tmon-Timestamp", ts)
	req.Header.Set("X-Tmon-Nonce", nonce)
	req.Header.Set("X-Tmon-Signature", sig)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)

	out := map[string]any{"addr": addr, "probe_url": url}
	switch {
	case err != nil:
		out["broker"] = "down"
		out["error"] = err.Error()
	case resp.StatusCode == http.StatusOK:
		out["broker"] = "leader_elsewhere"
		out["http_status"] = resp.StatusCode
		resp.Body.Close()
	default:
		out["broker"] = "up_but_rejecting"
		out["http_status"] = resp.StatusCode
		resp.Body.Close()
	}

	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

// runLogs follows the broker's /firmware-logs endpoint. It prints `tail`
// backlog lines, then polls every 500ms and prints whatever is new. We
// rely on the broker's monotonic `total_available` counter to detect new
// lines without re-printing the buffer: keep the high-water mark, ask for
// `delta` lines, print the last `delta` of the response. If the ring
// evicted faster than we polled, we surface a "[N lines lost]" notice so
// the gap is obvious.
//
// Exit codes:
//
//	0 — Ctrl-C
//	1 — broker unreachable (after a couple of retries on first hit)
//	2 — auth / config error (PSK mismatch, etc.)
func runLogs(cfg *config.Config, tail int) int {
	if tail < 0 {
		tail = 0
	}
	if tail > 2000 {
		tail = 2000
	}

	host := cfg.Server.Bind
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	base := "http://" + net.JoinHostPort(host, strconv.Itoa(cfg.Server.Port)) + "/firmware-logs"

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// First fetch: ask for the backlog so the user sees something
	// immediately, even if the device hasn't said anything since they
	// last looked.
	resp, lostInitial, err := fetchLogs(ctx, cfg, base, tail)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tokenmonitor-mcp logs: %v\n", err)
		return 1
	}
	_ = lostInitial // backlog fetch — nothing to "lose" yet.
	if !resp.Connected && cfg.Serial.Device == "" {
		fmt.Fprintln(os.Stderr, "tokenmonitor-mcp logs: no [serial] device configured in tokenmonitor.toml; the broker has nothing to stream.")
		return 2
	}
	for _, l := range resp.Lines {
		fmt.Println(l)
	}
	highWater := resp.Total

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	connected := resp.Connected
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
		}
		// Cap requested limit so a momentary giant burst doesn't pull a
		// 2000-line block: if delta>1000 we already missed live and just
		// catch up with the recent tail.
		want := 1000
		next, lost, err := fetchLogs(ctx, cfg, base, want)
		if err != nil {
			// Transient: the leader may be re-electing. Note it once
			// and keep polling.
			fmt.Fprintf(os.Stderr, "tokenmonitor-mcp logs: %v (retrying)\n", err)
			continue
		}
		if next.Connected != connected {
			if next.Connected {
				fmt.Fprintln(os.Stderr, "[serial: reconnected]")
			} else {
				fmt.Fprintln(os.Stderr, "[serial: device disconnected]")
			}
			connected = next.Connected
		}
		if next.Total <= highWater {
			continue
		}
		delta := next.Total - highWater
		if delta > len(next.Lines) {
			fmt.Fprintf(os.Stderr, "[%d lines lost — ring evicted faster than polling]\n", delta-len(next.Lines))
			delta = len(next.Lines)
		}
		for _, l := range next.Lines[len(next.Lines)-delta:] {
			fmt.Println(l)
		}
		highWater = next.Total
		_ = lost
	}
}

type firmwareLogsBody struct {
	Connected bool     `json:"connected"`
	Total     int      `json:"total_available"`
	Lines     []string `json:"lines"`
}

// fetchLogs issues one signed GET to /firmware-logs?limit=…. The second
// return value is reserved for future "lost lines" plumbing exposed by
// the broker (currently unused).
func fetchLogs(ctx context.Context, cfg *config.Config, base string, limit int) (firmwareLogsBody, int, error) {
	if limit < 1 {
		limit = 1
	}
	url := base + "?limit=" + strconv.Itoa(limit)
	nonce := freshHexNonce()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := auth.ComputeSignature(cfg.PSK(), "GET", "/firmware-logs", ts, nonce, "", "")

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("X-Tmon-Timestamp", ts)
	req.Header.Set("X-Tmon-Nonce", nonce)
	req.Header.Set("X-Tmon-Signature", sig)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return firmwareLogsBody{}, 0, fmt.Errorf("broker unreachable: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return firmwareLogsBody{}, 0, fmt.Errorf("broker http %d: %s", resp.StatusCode, string(body))
	}
	var out firmwareLogsBody
	if err := json.Unmarshal(body, &out); err != nil {
		return firmwareLogsBody{}, 0, fmt.Errorf("decode body: %w", err)
	}
	return out, 0, nil
}

// freshHexNonce mirrors the MCP-side helper: 32 hex chars from crypto/rand
// so the broker's isHex32 check accepts it.
func freshHexNonce() string {
	var b [16]byte
	_, _ = cryptorand.Read(b[:])
	return hex.EncodeToString(b[:])
}
