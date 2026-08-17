#!/usr/bin/env bash
#
# pp_verify.sh  --  Confirm CLIENT-SIDE prototype pollution the correct way.
# ---------------------------------------------------------------------------
# Reflection in the HTML body does NOT confirm prototype pollution. The payload
# (?__proto__[KEY]=VAL / constructor[prototype][KEY]=VAL) only pollutes
# Object.prototype at RUNTIME in the browser. So this script drives a real
# headless Chrome over the DevTools Protocol, loads each PoC URL, and checks:
#
#         Object.prototype[KEY] === VAL      ->  CONFIRMED
#         undefined                          ->  FALSE POSITIVE
#
# Dependencies (all present by default on Kali):
#   * chromium / chromium-browser / google-chrome   (a Chromium-based browser)
#   * python3   (stdlib only -- used for a tiny CDP WebSocket client)
#   * curl
#
# Usage:
#   ./pp_verify.sh urls.txt                 # one PoC URL per line
#   ./pp_verify.sh urls.txt --headful       # watch it in a visible window
#   ./pp_verify.sh urls.txt --wait 3.0      # seconds to let page JS settle
#
# Outputs (in current dir):
#   confirmed_pp.txt        real prototype pollution (with evidence)
#   falsepositive_pp.txt    candidates that never reached Object.prototype
#
# LEGAL: only test targets you are explicitly authorized to assess.
# ---------------------------------------------------------------------------
set -euo pipefail

# -------------------------------------------------------------- args & deps
INPUT="${1:-}"
if [[ -z "$INPUT" || ! -f "$INPUT" ]]; then
  echo "usage: $0 <urls.txt> [--headful] [--wait SECONDS] [--port N]" >&2
  exit 1
fi
shift || true

HEADFUL=0
WAIT=2.5
PORT=9222
while [[ $# -gt 0 ]]; do
  case "$1" in
    --headful) HEADFUL=1 ;;
    --wait)    WAIT="${2:-2.5}"; shift ;;
    --port)    PORT="${2:-9222}"; shift ;;
    *) echo "[!] unknown option: $1" >&2; exit 1 ;;
  esac
  shift
done

CHROME="$(command -v chromium 2>/dev/null || command -v chromium-browser 2>/dev/null \
        || command -v google-chrome 2>/dev/null || command -v google-chrome-stable 2>/dev/null || true)"
if [[ -z "$CHROME" ]]; then
  echo "[!] No Chromium-based browser found. Install one, e.g.: sudo apt install chromium" >&2
  exit 1
fi
command -v python3 >/dev/null || { echo "[!] python3 required"; exit 1; }
command -v curl    >/dev/null || { echo "[!] curl required"; exit 1; }

CONFIRMED="confirmed_pp.txt"
FALSEPOS="falsepositive_pp.txt"
: > "$CONFIRMED"
: > "$FALSEPOS"

# -------------------------------------------------- minimal CDP WS client
# stdlib-only python: performs the WebSocket handshake, navigates the tab to
# the PoC URL, waits, then reads Object.prototype[KEY] and ({})[KEY].
CDP_PY="$(mktemp --suffix=.py)"
cat > "$CDP_PY" <<'PYEOF'
import sys, socket, os, base64, json, struct, time, hashlib

ws_url, target_url, key, expected, wait_s = sys.argv[1:6]
wait_s = float(wait_s)

# parse ws://host:port/path
assert ws_url.startswith("ws://")
hostport, path = ws_url[5:].split("/", 1)
path = "/" + path
host, port = hostport.split(":")
port = int(port)

sock = socket.create_connection((host, port), timeout=15)
wskey = base64.b64encode(os.urandom(16)).decode()
req = (f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n"
       "Upgrade: websocket\r\nConnection: Upgrade\r\n"
       f"Sec-WebSocket-Key: {wskey}\r\nSec-WebSocket-Version: 13\r\n\r\n")
sock.sendall(req.encode())

# read handshake headers
buf = b""
while b"\r\n\r\n" not in buf:
    buf += sock.recv(4096)

def send(obj):
    data = json.dumps(obj).encode()
    hdr = bytearray([0x81])            # FIN + text frame
    n = len(data)
    mask = os.urandom(4)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126); hdr += struct.pack(">H", n)
    else:
        hdr.append(0x80 | 127); hdr += struct.pack(">Q", n)
    hdr += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    sock.sendall(bytes(hdr) + masked)

_rbuf = b""
def _read(n):
    global _rbuf
    while len(_rbuf) < n:
        chunk = sock.recv(65536)
        if not chunk:
            raise EOFError
        _rbuf += chunk
    out, _rbuf = _rbuf[:n], _rbuf[n:]
    return out

def recv():
    b0, b1 = _read(2)
    ln = b1 & 0x7f
    if ln == 126:
        ln = struct.unpack(">H", _read(2))[0]
    elif ln == 127:
        ln = struct.unpack(">Q", _read(8))[0]
    payload = _read(ln)
    return json.loads(payload.decode("utf-8", "replace"))

def wait_for(msg_id, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        sock.settimeout(max(0.1, end - time.time()))
        try:
            m = recv()
        except (socket.timeout, EOFError):
            break
        if m.get("id") == msg_id:
            return m
    return None

send({"id": 1, "method": "Page.enable"})
send({"id": 2, "method": "Runtime.enable"})
send({"id": 3, "method": "Page.navigate", "params": {"url": target_url}})
wait_for(3)
time.sleep(wait_s)   # let client routers / query-string parsers run

expr = ("(function(){var k=%s;return JSON.stringify("
        "{proto:Object.prototype[k], empty:({})[k]});})()" % json.dumps(key))
send({"id": 4, "method": "Runtime.evaluate",
      "params": {"expression": expr, "returnByValue": True}})
resp = wait_for(4)
try:
    val = resp["result"]["result"]["value"]
    data = json.loads(val)
except Exception:
    print("ERROR"); sys.exit(0)

got = data.get("empty")
if got is None:
    got = data.get("proto")
if got is not None and str(got) == expected:
    print("CONFIRMED\t%s" % got)
else:
    print("FALSEPOS\t%s" % ("undefined" if got is None else got))
PYEOF

# ------------------------------------------------------------ launch chrome
PROFILE="$(mktemp -d)"
HL="--headless=new"
[[ "$HEADFUL" -eq 1 ]] && HL=""
"$CHROME" $HL --disable-gpu --no-first-run --no-default-browser-check \
  --no-sandbox --disable-dev-shm-usage \
  --remote-debugging-port="$PORT" --user-data-dir="$PROFILE" about:blank \
  >/dev/null 2>&1 &
CHROME_PID=$!

cleanup() { kill "$CHROME_PID" >/dev/null 2>&1 || true; rm -rf "$PROFILE" "$CDP_PY"; }
trap cleanup EXIT

# wait for DevTools endpoint
for _ in $(seq 1 40); do
  curl -s "http://127.0.0.1:$PORT/json/version" >/dev/null 2>&1 && break
  sleep 0.25
done

# ----------------------------------------------- gadget extraction from URL
# Emits "KEY<TAB>VALUE" lines for every __proto__[K]=V / constructor[prototype][K]=V.
extract_gadgets() {
  local url; url="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.unquote(sys.argv[1]))' "$1")"
  echo "$url" | grep -oE '__proto__\[[^]]+\]=[^&[:space:]]+' \
    | sed -E 's/__proto__\[([^]]+)\]=(.*)/\1\t\2/'
  echo "$url" | grep -oE 'constructor\[prototype\]\[[^]]+\]=[^&[:space:]]+' \
    | sed -E 's/.*\[([^]]+)\]=(.*)/\1\t\2/'
}

# Build a CONTROL url: same URL with all __proto__ / constructor[prototype] params
# removed. Used for the baseline run that proves the payload is what caused pollution.
strip_payload() {
  python3 - "$1" <<'PY'
import sys, urllib.parse as u
p = u.urlsplit(sys.argv[1])
def bad(k):
    return ('__proto__' in k) or ('constructor[' in k) or ('prototype' in k)
q = [(k, v) for k, v in u.parse_qsl(p.query, keep_blank_values=True) if not bad(k)]
frag = '' if ('__proto__' in p.fragment or 'constructor[' in p.fragment) else p.fragment
print(u.urlunsplit((p.scheme, p.netloc, p.path, u.urlencode(q), frag)))
PY
}

# ------------------------------------------------------------------- main loop
n_conf=0; n_fp=0
while IFS= read -r url || [[ -n "$url" ]]; do
  url="$(echo "$url" | tr -d '\r' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//')"
  [[ -z "$url" || "$url" == \#* ]] && continue
  [[ "$url" =~ ^https?:// ]] || { echo "[skip] not http(s): $url"; continue; }

  # unique gadget pairs
  mapfile -t GADGETS < <(extract_gadgets "$url" | sort -u)
  if [[ ${#GADGETS[@]} -eq 0 ]]; then
    echo "[skip] no __proto__/constructor gadget: $url"; continue
  fi

  # fresh tab -> get its webSocketDebuggerUrl
  TAB_JSON="$(curl -s -X PUT "http://127.0.0.1:$PORT/json/new?about:blank" \
             || curl -s "http://127.0.0.1:$PORT/json/new?about:blank")"
  WS="$(echo "$TAB_JSON" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("webSocketDebuggerUrl",""))' 2>/dev/null || true)"
  TAB_ID="$(echo "$TAB_JSON" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("id",""))' 2>/dev/null || true)"
  if [[ -z "$WS" ]]; then echo "[err ] could not open tab for $url"; continue; fi

  CONTROL_URL="$(strip_payload "$url")"

  confirmed_here=0; baseline_here=0; evidence=""
  for g in "${GADGETS[@]}"; do
    key="${g%%$'\t'*}"; val="${g#*$'\t'}"
    [[ -z "$key" || "$key" == "$g" ]] && continue

    # --- CONTROL run: payload stripped. Key MUST be absent here. If it's already
    #     present, the value is not caused by our payload (framework/pre-existing)
    #     -> reject to avoid a false positive.
    RES_C="$(python3 "$CDP_PY" "$WS" "$CONTROL_URL" "$key" "$val" "$WAIT" 2>/dev/null || echo ERROR)"
    st_c="${RES_C%%$'\t'*}"

    # --- TEST run: full payload URL. Fresh document (Page.navigate) resets the realm,
    #     so Object.prototype starts clean before the payload is parsed.
    RES_T="$(python3 "$CDP_PY" "$WS" "$url" "$key" "$val" "$WAIT" 2>/dev/null || echo ERROR)"
    st_t="${RES_T%%$'\t'*}"; got_t="${RES_T#*$'\t'}"

    if [[ "$st_t" == "CONFIRMED" && "$st_c" != "CONFIRMED" ]]; then
      confirmed_here=1
      evidence+="${key}=${val} [control:undefined -> payload:\"${got_t}\"]; "
    elif [[ "$st_t" == "CONFIRMED" && "$st_c" == "CONFIRMED" ]]; then
      baseline_here=1
      evidence+="${key} present WITHOUT payload (pre-existing, not pollution); "
    fi
  done

  # close tab
  [[ -n "$TAB_ID" ]] && curl -s "http://127.0.0.1:$PORT/json/close/$TAB_ID" >/dev/null 2>&1 || true

  if [[ "$confirmed_here" -eq 1 ]]; then
    echo "[CONFIRMED] $url"
    echo "            $evidence"
    echo "$url   # $evidence" >> "$CONFIRMED"
    ((n_conf++)) || true
  elif [[ "$baseline_here" -eq 1 ]]; then
    echo "[FALSE POS] $url  (key present in control run -> not caused by payload)"
    echo "$url   # baseline/pre-existing, not pollution" >> "$FALSEPOS"
    ((n_fp++)) || true
  else
    echo "[FALSE POS] $url  (gadget never reached Object.prototype)"
    echo "$url" >> "$FALSEPOS"
    ((n_fp++)) || true
  fi
done < "$INPUT"

echo "============================================================"
echo "Confirmed prototype pollution : $n_conf  -> $CONFIRMED"
echo "Rejected (false positives)    : $n_fp  -> $FALSEPOS"
echo "  (confirmation = control run undefined AND payload run == value)"
echo "============================================================"
