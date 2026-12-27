#!/bin/sh
# test-parity.sh — the same hostile or unusual requests against the three real
# brokers, which must all answer the same way.
#
# The unit suites pin each implementation against shared vectors; they cannot
# see what only exists in a running process: a request that is never answered, a
# record that no longer loads after a restart, a descriptor that is never
# closed, a poller that one runtime forgot to start. Every check here failed in
# at least one runtime when it was written.
#
# Each runtime gets a throwaway $HOME, a kernel-assigned loopback port and a
# local stand-in for the marketplace catalog; nothing leaves this machine.
# The update notice is only checked 30 s after a broker starts, so the runtimes
# run in parallel and the whole suite takes about 40 s.
#
# Runtimes whose dependencies are absent are SKIPped, as in test-startup.sh.
#
# Run: sh server/test-parity.sh   (exit 0 = all passed)
set -u

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/tmon-parity-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

pass=0 fail=0 skip=0
ok()   { pass=$((pass+1)); printf 'ok   - %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf 'FAIL - %s\n' "$1"; [ -n "${2:-}" ] && printf '       %s\n' "$2"; }
skipped() { skip=$((skip+1)); printf 'SKIP - %s\n' "$1"; }

if ! command -v python3 >/dev/null 2>&1; then
    skipped "python3 unavailable (it drives the requests)"
    exit 0
fi

go_cmd="" py_cmd="" js_cmd=""
if command -v go >/dev/null 2>&1; then
    if ( cd "$here/go" && go build -ldflags "-X main.Version=$(cat "$here/VERSION")" -o "$work/tokenmonitor-mcp-go" ./cmd/tokenmonitor-mcp ) >"$work/gobuild.log" 2>&1; then
        go_cmd="$work/tokenmonitor-mcp-go"
    else
        bad "go build" "$(tail -n 5 "$work/gobuild.log")"
    fi
fi
if [ -x "$here/py/.venv/bin/python" ] && "$here/py/.venv/bin/python" -c 'import aiohttp, mcp, tomli_w' >/dev/null 2>&1; then
    py_cmd="$here/py/.venv/bin/python -m tmon_mcp"
elif PYTHONPATH="$here/py/src" python3 -c 'import aiohttp, mcp, tomli_w' >/dev/null 2>&1; then
    py_cmd="python3 -m tmon_mcp"
fi
if command -v node >/dev/null 2>&1 && [ -d "$here/js/node_modules" ]; then
    js_cmd="node $here/js/src/index.js"
fi

# The driver: one runtime, one line per check on stdout as "<check>\t<result>".
cat > "$work/driver.py" <<'PY'
import hashlib, hmac, http.server, json, os, secrets, signal, socket, struct
import subprocess, sys, threading, time

work, src, cmd = sys.argv[1], sys.argv[2], sys.argv[3:]
DEV, UNKNOWN = "ab12cd34", "deadbeef"
DEV_PSK = bytes(range(32))
PASSPHRASE = "parity-test-secret"
BROKER_PSK = hashlib.sha256(PASSPHRASE.encode()).digest()
SERIAL, SKU, FW = "CWM-S1-MAD-2620-100042-K", "S1", "1.0.3"

home = os.path.join(work, "home")
conf = os.path.join(home, ".config", "tokenmonitor")
devices = os.path.join(conf, "devices")
for d in (devices, os.path.join(conf, "firmware"), os.path.join(home, ".claude"), os.path.join(work, "run")):
    os.makedirs(d, mode=0o700)

def write(path, text):
    with open(path, "w") as f:
        f.write(text)

write(os.path.join(home, ".claude", ".credentials.json"), json.dumps({"claudeAiOauth": {
    "accessToken": "not-a-token", "refreshToken": "", "expiresAt": int(time.time() + 86400) * 1000}}))
record = os.path.join(devices, DEV + ".toml")
write(record, f"""schema_version = 3
device_id = "{DEV}"
serial_number = "{SERIAL}"
hw_sku = "{SKU}"

[active]
version = 1
psk_hex = "{DEV_PSK.hex()}"
firmware_version = "{FW}"
""")
with open(os.path.join(conf, "firmware", "fw.bin"), "wb") as f:
    f.write(b"\x5a" * (8 << 20))

class Catalog(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"plugins": [{"name": "tokenmonitor", "version": "99.0.0"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
catalog = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Catalog)
threading.Thread(target=catalog.serve_forever, daemon=True).start()

env = {k: v for k, v in os.environ.items() if not k.startswith(("TMON_", "TOKENMONITOR_", "XDG_", "CLAUDE_", "CODEX_"))}
env.update(HOME=home, PYTHONPATH=src, TMON_RUNTIME_DIR=os.path.join(work, "run"),
           TMON_MARKETPLACE_URL=f"http://127.0.0.1:{catalog.server_port}/marketplace.json")
log = open(os.path.join(work, "broker.log"), "ab")
daemon = port = None

def start():
    # A new port each time: connections of the previous run may still hold the
    # old one in TIME_WAIT, which the Python broker does not bind over.
    global daemon, port
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    write(os.path.join(conf, "tokenmonitor.toml"), f"""[server]
bind = "127.0.0.1"
port = {port}

[auth]
psk_passphrase = "{PASSPHRASE}"

[ota]
enabled = false
""")
    daemon = subprocess.Popen(cmd + ["--persistent-daemon"], env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
    for _ in range(200):
        if daemon.poll() is not None:
            raise RuntimeError(f"broker exited {daemon.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return time.time()
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("broker never listened")

def stop():
    if daemon and daemon.poll() is None:
        daemon.send_signal(signal.SIGTERM)
        try:
            daemon.wait(15)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()

def signed(psk, path, device="", version="", extra=()):
    """Headers for a GET of the DECODED path (bytes), as raw (name, bytes)."""
    ts, nonce = str(int(time.time())), secrets.token_hex(16)
    msg = b"\n".join([b"GET", path, ts.encode(), nonce.encode(), device.encode(), version.encode()])
    h = [("X-Tmon-Timestamp", ts.encode()), ("X-Tmon-Nonce", nonce.encode()),
         ("X-Tmon-Signature", hmac.new(psk, msg, hashlib.sha256).hexdigest().encode())]
    if device:
        h += [("X-Tmon-Device", device.encode()), ("X-Tmon-Config-Version", version.encode())]
    return h + list(extra)

def connect(target, headers=(), host=b"127.0.0.1", method=b"GET"):
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.settimeout(5)
    s.sendall(method + b" " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\nConnection: close\r\n"
              + b"".join(n.encode() + b": " + v + b"\r\n" for n, v in headers) + b"\r\n")
    return s

def status(target, headers=(), **kw):
    try:
        with connect(target, headers, **kw) as s:
            line = s.makefile("rb").readline()
    except OSError as e:
        return f"no answer ({type(e).__name__})"
    parts = line.split()
    return parts[1].decode() if len(parts) > 1 else "no answer"

def sync(device=DEV, psk=DEV_PSK, extra=()):
    path = f"/device/{device}/sync".encode()
    return status(path, signed(psk, path, device, "1", extra))

def report(name, value):
    print(f"{name}\t{value}", flush=True)

def health_twice():
    """tokenmonitor_health twice from one MCP session; the self_ping verdicts."""
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "parity", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    p = subprocess.Popen(cmd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
    timer = threading.Timer(20, p.kill)
    timer.start()
    verdicts = []
    try:
        for m in msgs:
            p.stdin.write(json.dumps(m) + "\n")
        p.stdin.flush()
        for i in (2, 3):
            p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": "tools/call",
                                      "params": {"name": "tokenmonitor_health", "arguments": {}}}) + "\n")
            p.stdin.flush()
            for line in p.stdout:
                m = json.loads(line)
                if m.get("id") == i:
                    checks = json.loads(m["result"]["content"][0]["text"])["checks"]
                    verdicts += [("pass" if c["pass"] else c["detail"]) for c in checks if c["name"] == "self_ping"]
                    break
        p.stdin.close()
        p.wait(10)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as e:
        verdicts.append(f"{type(e).__name__}: {e}")
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
        p.wait()
    return ",".join(verdicts)

def status_twice():
    out = []
    for _ in range(2):
        r = subprocess.run(cmd + ["--status"], env=env, capture_output=True, text=True, timeout=20)
        d = json.loads(r.stdout)
        out.append(f"{d.get('broker')}/{d.get('http_status')}")
    return ",".join(out)

def fields():
    want = {"serial_number": SERIAL, "hw_sku": SKU, "firmware_version": FW}
    with open(record, "rb") as f:
        text = f.read()
    return "kept" if all(f'{k} = "{v}"'.encode() in text for k, v in want.items()) else "changed"

def aborted_downloads():
    fd_dir = f"/proc/{daemon.pid}/fd"
    if not os.path.isdir(fd_dir):
        return "bounded"  # no /proc here (macOS): nothing to count
    path = b"/firmware/fw.bin"
    def aborted():
        s = connect(path, signed(BROKER_PSK, path))
        got = s.recv(4096)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        return got.startswith(b"HTTP/1.1 200")
    if not aborted():
        return "download refused"
    time.sleep(0.5)
    before = len(os.listdir(fd_dir))
    for _ in range(30):
        aborted()
    for _ in range(30):
        grown = len(os.listdir(fd_dir)) - before
        if grown <= 3:
            return "bounded"
        time.sleep(0.1)
    return f"{grown} descriptors left open"

try:
    start()
    report("sync", sync())
    # Not covered by the signature, so anyone on the path can set them.
    report("hostile-headers", sync(extra=[("X-Tmon-Serial", b"CWM-\xff"), ("X-Tmon-Sku", b"S\xff"),
                                          ("X-Tmon-Fw-Version", b"1.0\xff")]))
    report("hostile-headers-record", fields())
    report("unknown-device-sync", sync(UNKNOWN))
    path = b"/credentials"
    report("unknown-device-credentials", status(path, signed(DEV_PSK, path, UNKNOWN, "1")))
    report("unknown-device-lock", "present" if any(n.startswith(UNKNOWN) for n in os.listdir(devices)) else "absent")
    report("status-twice", status_twice())
    report("health-twice", health_twice())
    report("host-with-bad-port", status(b"/credentials", host=b"broker:99999"))
    report("double-slash", "answered" if status(b"//").isdigit() else "no answer")
    wrong = signed(b"\0" * 32, "/usage/\u00f1".encode())
    report("non-ascii-path-bad-signature", status(b"/usage/%C3%B1", wrong))
    good = status(b"/usage/%C3%B1", signed(BROKER_PSK, "/usage/\u00f1".encode()))
    report("non-ascii-path-good-signature", good)
    report("aborted-downloads", aborted_downloads())
    stop()
    began = start()
    report("sync-after-restart", sync())
    notice = "missing"
    while time.time() - began < 45 and notice == "missing":
        with open(log.name, "rb") as f:
            if b"is behind published 99.0.0" in f.read():
                notice = "logged"
                break
        time.sleep(0.5)
    report("update-notice", notice)
except Exception as e:  # noqa: BLE001 — reported as a failed check, with the log
    report("driver", f"{type(e).__name__}: {e}")
finally:
    stop()
PY

run_rt() { # <rt> <cmd>
    mkdir -p "$work/$1"
    # $2 unquoted: a command with its arguments.
    python3 "$work/driver.py" "$work/$1" "$here/py/src" $2 >"$work/$1.out" 2>"$work/$1.err"
}

pids=""
for rt in go py js; do
    eval "cmd=\$${rt}_cmd"
    [ -n "$cmd" ] || continue
    run_rt "$rt" "$cmd" &
    pids="$pids $!"
done
[ -n "$pids" ] && wait $pids

# One expected result per check, the same for every runtime.
while read -r check want; do
    for rt in go py js; do
        eval "cmd=\$${rt}_cmd"
        [ -n "$cmd" ] || continue
        got=$(awk -F '\t' -v c="$check" '$1==c {print $2; exit}' "$work/$rt.out")
        if [ "$got" = "$want" ]; then
            ok "$rt/$check: $want"
        else
            bad "$rt/$check" "want '$want', got '${got:-nothing}'"
        fi
    done
done <<'WANT'
sync 200
hostile-headers 200
hostile-headers-record kept
unknown-device-sync 404
unknown-device-credentials 404
unknown-device-lock absent
status-twice leader_elsewhere/200,leader_elsewhere/200
health-twice pass,pass
host-with-bad-port 401
double-slash answered
non-ascii-path-bad-signature 401
non-ascii-path-good-signature 501
aborted-downloads bounded
sync-after-restart 200
update-notice logged
WANT

for rt in go py js; do
    eval "cmd=\$${rt}_cmd"
    [ -n "$cmd" ] || { skipped "$rt runtime not available on this host"; continue; }
    err=$(awk -F '\t' '$1=="driver" {print $2}' "$work/$rt.out"; tail -n 3 "$work/$rt.err")
    [ -z "$err" ] || { bad "$rt/driver" "$err"; tail -n 15 "$work/$rt/broker.log" 2>/dev/null | cut -c1-300; }
done

printf '\n%d passed, %d failed, %d skipped\n' "$pass" "$fail" "$skip"
[ "$fail" -eq 0 ]
