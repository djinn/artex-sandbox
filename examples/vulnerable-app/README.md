# Vulnerable SAST demo app

**Intentionally vulnerable. Do not deploy or expose on a network.**

A small Flask app plus a C native helper used to exercise a SAST scanner end to end
under Podman: run the app, confirm each bug live with `curl`, then scan the source
with GSC SAST and compare against the ground truth.

## Files

| File | Purpose |
|---|---|
| `app.py` | Flask app with SQLi, XSS, SSTI, command injection, path traversal, unsafe pickle, plus safe twins |
| `native/echo.c` | C helper with an unbounded `strcpy` into a 32-byte stack buffer |
| `Dockerfile` | `python:3.12-alpine` image with Flask pinned |

## Run the app with Podman

```bash
podman build -t localhost/vulnerable-sast-demo:latest .
podman run -d --name vuln-sast-demo -p 127.0.0.1:8099:8099 \
  localhost/vulnerable-sast-demo:latest
curl -sS http://127.0.0.1:8099/health
```

### Confirm the bugs live

```bash
# SQL injection: returns every user
curl -sS --get --data-urlencode "name=' OR '1'='1' -- " \
  http://127.0.0.1:8099/user

# Reflected XSS: payload echoed unescaped
curl -sS --get --data-urlencode 'name=<script>alert(1)</script>' \
  http://127.0.0.1:8099/hello

# SSTI: evaluates the template expression
curl -sS --get --data-urlencode 'tpl={{7*7}}' \
  http://127.0.0.1:8099/ssti

# Command injection: runs id after ping
curl -sS --get --data-urlencode 'host=127.0.0.1; id' \
  http://127.0.0.1:8099/ping

# Path traversal: reads /etc/passwd
curl -sS --get --data-urlencode 'file=../../etc/passwd' \
  http://127.0.0.1:8099/file | head -3
```

Safe twins must behave safely:

```bash
curl -sS --get --data-urlencode "name=' OR '1'='1' -- " \
  http://127.0.0.1:8099/user_safe            # no rows
curl -sS --get --data-urlencode 'name=<script>alert(1)</script>' \
  http://127.0.0.1:8099/hello_safe           # &lt;script&gt;...
```

> The demo container runs as root by default; `curl` on
> `127.0.0.1:8099/ping?host=127.0.0.1;id` proves command injection. Keep it bound to
> loopback and remove it after testing.

## Scan the source with GSC SAST under Podman

`--echelon 12` runs the source and security echelons (the SQL injection detector is
in echelon 2).

```bash
IMG=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
podman volume create gsc-demo-state >/dev/null 2>&1 || true

podman run --rm \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -v "$PWD:/data:ro" -v gsc-demo-state:/app/.hermes/state \
  -e GSC_ALLOWED_ROOTS=/data \
  "$IMG" scan /data --echelon 12 --ci --json
```

## Ground truth and observed results

Validated with the pinned GSC image above under Podman 5.4.2. The scan produced 24
findings; the security-relevant ones:

| Seed | Location | Class | GSC rule(s) | Result |
|---|---|---|---|---|
| SQLi | `app.py` 68–69 | SQL injection | `GS005` CRITICAL ×2 | detected |
| Reflected XSS | `app.py` 89 | XSS (CWE-79) | `GS020` HIGH | detected |
| SSTI | `app.py` 101 | SSTI (CWE-94) | `GS020` CRITICAL | detected |
| Command injection | `app.py` 108 | Command injection | `GS004` HIGH, `GS037` MEDIUM | detected |
| Path traversal | `app.py` 118 | Path traversal | `GS037` HIGH | detected |
| Unsafe deserialization | `app.py` 131 | `pickle.loads` | `GS037` HIGH | detected |
| Buffer overflow | `native/echo.c` 12 | Stack overflow | `GS046` CRITICAL | detected |
| Safe twins | `app.py` `*_safe` | none | — | no findings |

Also observed: `GS031` MEDIUM/LOW for the Dockerfile running as root and missing
`HEALTHCHECK`, and `GS025-debug_mode_implicit` on `app.run(...)` at `app.py:144` — a
false positive, since Flask's default is `debug=False`.

## Run through ARTEX (observed)

The source tree was also scanned by an ARTEX audit task (DeepSeek `deepseek-v4-pro`
over rootless Podman) with this directory mounted at `/data/fixture` in the GSC MCP
server. The worker recorded **7 findings** — SQLi, reflected XSS, SSTI, command
injection, path traversal, unsafe `pickle` deserialization and the C buffer overflow —
with no findings on the safe twins. Because `scan_repo` attaches no PoC, every finding
is `verification_status: unverified` with a static-analysis proof basis (the same
classes the GSC CLI reported above). This app was not running inside the task, so no
runtime verification was attempted.

See [TESTING.md](../../TESTING.md) for the full walkthrough with ARTEX, including the
Worker MCP/skill visibility step and expected results.
