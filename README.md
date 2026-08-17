# Web Cache Poisoning & Prototype Pollution Toolkit

A small set of low-false-positive tools for authorized web security testing and bug bounty.
Each tool is built around **confirmation, not just reflection** — a candidate is only
reported when the vulnerable behavior is actually reproduced, which keeps the noise down.

| Tool | Language | What it does |
|------|----------|--------------|
| `cache_poison_scanner.py` | Python 3 | Detects web cache poisoning (headers / query / fat-GET) and generates Burp + curl PoCs |
| `pp_verify.sh` | Bash + headless Chrome | Confirms client-side prototype pollution PoC URLs (no npm/pip) |
| `proto_pollution_verify.js` | Node + Playwright | Same as above, if you prefer a Node/Playwright stack |

> **Legal / scope:** Only run these against systems you are explicitly authorized to
> test. Cache poisoning affects shared infrastructure; the scanner uses cache-busters to
> isolate its probes, but you remain responsible for staying in scope.

---

## 1. `cache_poison_scanner.py` — Web Cache Poisoning scanner (v2)

### Vector coverage
- **Header poisoning** — 17 unkeyed request headers reflected into a cacheable response,
  grouped by value class so each gets a sensible canary shape:
  - *host*: `X-Forwarded-Host`, `X-Host`, `X-Forwarded-Server`, `X-Original-Host`,
    `X-HTTP-Host-Override`, `X-Host-Override`, `X-Forwarded-Host-Original`
  - *path*: `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Prefix`, `X-Forwarded-Path`
  - *forwarded*: `Forwarded` (`host=…`)
  - *ip*: `X-Forwarded-For`, `X-Real-IP`, `X-Client-IP`, `True-Client-IP`
  - *url*: `X-Wap-Profile`
- **Query-string poisoning** — the URL's own parameters plus a generic set
  (`utm_source`, `callback`, `redirect`, `url`, `view`, `locale`, `currency`, …), so it
  works on URLs with **and** without existing parameters.
- **Fat-GET poisoning** (opt-in `--fat-get`) — a parameter sent in the GET **body**
  reflected into a cached GET response.

### True-positive model (why false positives stay low)
A finding must clear a five-stage gate:
0. **Baseline / control** — a clean request first confirms the endpoint actually caches;
   non-caching endpoints are skipped, so there are no speculative findings.
1. **Reflection** — a unique per-probe canary appears in the response.
2. **Cacheable** — a real cache signal is present: an explicit HIT
   (`X-Cache`/`CF-Cache-Status: HIT`), a rising `Age`, or `Cache-Control:
   public/s-maxage/max-age>0`. **Mere proxy presence (`Via`/`Varnish`) is *not* counted.**
3. **Not keyed** — if the tested input appears in the response's `Vary` header it is
   *keyed* (and therefore not poisonable), so it is **rejected**.
4. **Persisted** — an independent **clean** request on the *same cache key but without the
   payload* still returns the canary. Headers: the clean request drops the header. Query:
   it drops the injected parameter but keeps the cache-buster. The canary surviving proves
   the input is **unkeyed and cached** — real poisoning, not dynamic reflection.

It also records the **reflection context** (`Location` redirect, `href`/`src` attribute,
inline script, meta, or inert text) so you can judge exploitability at a glance.

### Confidence tiers
| Tier | Meaning |
|------|---------|
| `HIGH` | Persisted on the clean request **and** the clean response was an explicit cache HIT |
| `MEDIUM` | Persisted on the clean request, but no explicit HIT header was observed |
| `LOW` | Reflected + cacheable but not confirmed persisted (only shown with `--loose`) |

### Cache-buster concept
Every probe appends a unique `cpsbust=<random>` parameter, so each test occupies its own
cache key. You never poison the real production key that normal users hit, and each test
is isolated and repeatable.

### Usage
```bash
pip install requests
python3 cache_poison_scanner.py -i urls.txt -o results
python3 cache_poison_scanner.py -i urls.txt --fat-get           # add fat-GET vector
python3 cache_poison_scanner.py -i urls.txt --headers-only
```

Common options:
```
-t, --threads N        concurrent workers (default 10)
--timeout SECONDS      per-request timeout (default 15)
--headers-only         only test headers
--query-only           only test query strings
--fat-get              also test fat-GET (body reflected into a cached GET)
--confirm-tries N      confirmation attempts before giving up (default 2)
--delay SECONDS        pause before each confirmation request (default 0.3)
--loose                also report reflected+cacheable without persistence (more FPs)
--insecure             skip TLS verification
```

### Outputs (in `-o` / `--outdir`)
- `query_string_positives.txt` — confirmed query/fat-GET attack URLs, tagged by tier
- `header_injection_curls.txt` — `curl` commands per header finding
- `findings.json` — full structured evidence (canary, context, cache signals, tier, …)
- `poc/` — **one PoC file per finding**, plus `poc/poc_all.txt` (all concatenated)
- `scan.log` — run log

### PoC files (raw HTTP for Burp + curl)
Each finding produces a self-contained PoC with a **poison → verify** request pair, each
rendered as both a Burp-Repeater-pasteable raw HTTP request and a `curl` command:

```
STEP 1 - POISON   sends the payload; caches the malicious response under the
                  probe's unique cache-buster key
STEP 2 - VERIFY   same cache key, NO payload; the canary should still come back
                  -> served from the poisoned cache entry
```

For **header** findings, STEP 2 drops the injected header; for **query** findings, STEP 2
drops the injected parameter but keeps the cache-buster. Paste both raw requests into Burp
Repeater (or run the two curl commands) and a canary in the STEP 2 response — ideally
alongside a cache `HIT` header — confirms the poisoning.

### Input format
One URL per line. Lines starting with `#` are ignored. Example:
```
https://example.com/
https://shop.example.com/product?id=5&ref=home
example.net/search?q=test
```

---

## 2. `pp_verify.sh` — Client-side Prototype Pollution verifier (Bash)

### Why this exists
Reflection-based scanners flag prototype pollution when the payload appears in the HTML
response — but **reflection does not confirm prototype pollution**. The payload
(`?__proto__[KEY]=VAL` / `constructor[prototype][KEY]=VAL`) only pollutes
`Object.prototype` at **runtime in the browser's JS engine**; it is not expected in the
response body. So response-based checks produce false positives.

This script confirms the real thing by driving a headless browser and reading the
prototype at runtime.

### How it confirms (and rejects false positives)
For every candidate URL it runs a **differential (control vs test)** check per gadget:
1. **Control run** — the URL with the `__proto__` / `constructor[prototype]` params
   stripped. The key **must** be `undefined`.
2. **Test run** — the full payload URL. It reads `({})[KEY]` on a *fresh empty object*;
   if that returns your value, the property was inherited through the prototype chain →
   the prototype really is polluted.

A URL is written to `confirmed_pp.txt` **only when the control run is `undefined` AND the
test run equals the value** — proving the payload is what *caused* the pollution, not a
pre-existing/framework property. Everything else goes to `falsepositive_pp.txt`.

### Dependencies (all default on Kali)
- `chromium` / `chromium-browser` / `google-chrome`
- `python3` (standard library only — used for a tiny CDP WebSocket client)
- `curl`

No `npm`, no `pip`.

### Usage
```bash
chmod +x pp_verify.sh
./pp_verify.sh pp_candidates.txt              # one PoC URL per line
./pp_verify.sh pp_candidates.txt --headful    # watch it in a visible window
./pp_verify.sh pp_candidates.txt --wait 3.0   # seconds to let page JS settle
```

Options: `--headful`, `--wait SECONDS` (raise to 3–4s for SPAs that parse params late),
`--port N` (DevTools port, default 9222).

### Outputs
- `confirmed_pp.txt` — real prototype pollution, with control→payload evidence
- `falsepositive_pp.txt` — candidates that never reached `Object.prototype`

### Notes
- Chrome dislikes running as root. Either run as a normal user, or keep the `--no-sandbox`
  flag that's already in the script.
- Payloads are read from the query string. Fragment-only (`#__proto__[...]`) payloads that
  require in-page interaction may need a manual check.

### Manual one-liner (quickest single-URL check)
Open the PoC URL in a browser, then in DevTools console:
```js
Object.prototype.vhpp23891   // "polluted..." => real ; undefined => false positive
```

---

## 3. `proto_pollution_verify.js` — Prototype Pollution verifier (Node/Playwright)

Same confirmation approach as `pp_verify.sh`, for a Node/Playwright environment.

### Setup
```bash
npm init -y
npm i playwright
npx playwright install chromium
```

### Usage
```bash
node proto_pollution_verify.js pp_candidates.txt
node proto_pollution_verify.js pp_candidates.txt --timeout 20000 --headful
```

### Outputs
- `confirmed_pp.txt` — confirmed prototype pollution (with evidence)
- `falsepositive_pp.txt` — rejected candidates

---

## Recommended workflow

1. Collect target URLs (with and without parameters) into a text file.
2. Run `cache_poison_scanner.py` to find cache poisoning; review `*_positives.txt`, then
   open the matching file in `poc/` and reproduce the finding by pasting the STEP 1 →
   STEP 2 raw requests into Burp Repeater (or running the two curl commands). Prioritise
   `HIGH` over `MEDIUM`; treat `LOW` (loose mode only) as leads, not findings.
3. For prototype-pollution candidates flagged by other tooling, feed the PoC URLs into
   `pp_verify.sh` (or the Node version) to separate real hits from reflection noise.
4. For confirmed findings, identify a **gadget** (a place the app reads the polluted
   property, or renders the reflected value) to demonstrate real impact (e.g. DOM XSS,
   redirect hijack), then write it up using the generated PoC as the reproduction steps.

## Verification philosophy

Every tool here follows the same rule: *reproduce the effect on an independent request
before calling it a finding.* Cache poisoning is confirmed by a clean cache-key re-request;
prototype pollution is confirmed by a runtime control-vs-payload diff. That's what keeps
the true-positive rate high and the report clean.
