# Testing guide: from `artex-sandbox` to a confirmed finding

This walkthrough takes a fresh `artex-sandbox` install to a **successful vulnerability
test**: a source-code audit task that finds seeded SQL injection, XSS and buffer-overflow
bugs, verifies them, and records the findings in ARTEX.

It exercises the SAST workflow end to end:

- the `artex-sandbox` wizard and stack;
- an LLM provider;
- a deliberately vulnerable multi-language source fixture (with safe twins);
- the **GSC SAST** scanner exposed to ARTEX over MCP;
- task execution, PoC verification and the Findings view.

The example uses Python, Java and C because they cover the web and memory-safety classes
without needing a build step. The same procedure scales to Kotlin, Swift, Rust, Go, PHP
and other languages — see [Expanding the corpus](#expanding-the-corpus).

> **Authorization:** run this only against the local fixture you create below. The fixture
> is intentionally vulnerable; do not expose it on a network or commit it as production
> code.

---

## 1. Start the sandbox

Requirements: Docker Engine 24+ or Docker Desktop with Compose v2, `git`, `curl`, an
Anthropic/OpenAI key (or a local Ollama), and ports 8787/8788 free.

```bash
git clone https://github.com/djinn/artex-sandbox.git
cd artex-sandbox
./artex-sandbox
```

Answer the wizard:

| Prompt | Value for this guide |
|---|---|
| Console port | `8787` |
| Bind address | `127.0.0.1` |
| Image tag | default (`0.7.2`) |
| LLM provider | Anthropic / OpenAI / OpenAI-compatible / Ollama with a working key/model |

When it finishes, the wizard prints the console URL and a one-time setup token. Keep the
terminal output, or recover the token while no password is set:

```bash
./artex-sandbox token
./artex-sandbox status
./artex-sandbox doctor
```

Open <http://localhost:8787>, paste the setup token, choose a password (12+ characters),
and sign in. Confirm the dashboard loads.

> If you skip LLM setup in the wizard, configure it now in **System → LLM** before
> creating the task — the audit needs a working model.

---

## 2. Create the vulnerable source fixture

Create a small directory tree on the host. It contains one deliberately vulnerable file
per class and a safe twin that a correct scanner must **not** flag.

```bash
mkdir -p ~/artex-sast-fixture/{python,java,c,safe}

# Python — SQL injection: request data concatenated into a query (CWE-89)
cat > ~/artex-sast-fixture/python/vuln_sqli.py <<'PY'
from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.get("/user")
def get_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    query = "SELECT id, name FROM users WHERE name = '" + name + "'"
    return str(conn.execute(query).fetchall())
PY

# Java — reflected XSS: parameter written into an HTML response (CWE-79)
cat > ~/artex-sast-fixture/java/VulnXss.java <<'JAVA'
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;

public class VulnXss extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html");
        resp.getWriter().write("<h1>Hello " + name + "</h1>");
    }
}
JAVA

# C — stack buffer overflow: unbounded strcpy into a 16-byte buffer (CWE-120/121)
cat > ~/artex-sast-fixture/c/overflow.c <<'C'
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[16];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        printf("%s\n", buf);
    }
    return 0;
}
C

# Safe twins — parameterized query and bounded copy; must stay clean
cat > ~/artex-sast-fixture/safe/sqli_safe.py <<'PY'
from flask import Flask, request
import sqlite3

app = Flask(__name__)

@app.get("/user")
def get_user():
    name = request.args.get("name", "")
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT id, name FROM users WHERE name = ?", (name,)).fetchall())
PY

cat > ~/artex-sast-fixture/safe/overflow_safe.c <<'C'
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    char buf[16];
    if (argc > 1) {
        snprintf(buf, sizeof(buf), "%s", argv[1]);
        printf("%s\n", buf);
    }
    return 0;
}
C
```

Expected ground truth:

| File | Class | CWE | Safe twin |
|---|---|---|---|
| `python/vuln_sqli.py` | SQL injection | CWE-89 | `safe/sqli_safe.py` |
| `java/VulnXss.java` | Reflected XSS | CWE-79 | — |
| `c/overflow.c` | Stack buffer overflow | CWE-120 / 121 / 787 | `safe/overflow_safe.c` |

Record this table in a `manifest.json` if you want to score results mechanically later.

---

## 3. Run the SAST scanner and attach it to ARTEX

ARTEX reaches the scanner through its MCP interface. The scanner runs in its own
container, on the same Docker network as the `artex` service, with the fixture mounted
read-only.

### 3.1 Start the GSC scanner

Pinned image (never use a mutable tag) and a random MCP token:

```bash
export GSC_IMAGE=ghcr.io/poliakarmai/gsc-scanner@sha256:d56381e83e300dcbca06ad17475d877a648a0f59263f45330da9d7d4c4c3bf05
export GSC_TOKEN="$(openssl rand -hex 24)"

docker pull "$GSC_IMAGE"
docker volume create gsc-state
docker rm -f artex-gsc 2>/dev/null || true

docker run -d --name artex-gsc \
  --network artex-sandbox_default \
  --security-opt seccomp=unconfined \
  --security-opt apparmor=unconfined \
  -v "$HOME/artex-sast-fixture:/data/fixture:ro" \
  -v gsc-state:/app/.hermes/state \
  -e GSC_MCP_TOKEN="$GSC_TOKEN" \
  -e GSC_ALLOWED_ROOTS=/data \
  "$GSC_IMAGE" mcp --transport http --host 0.0.0.0 --port 8001

echo "GSC_TOKEN=$GSC_TOKEN"
```

Notes:

- The network name is `<compose-project>_default`; the wizard's default project is
  `artex-sandbox`. Check with `docker network ls | grep artex-sandbox` if you changed
  `ARTEX_SANDBOX_PROJECT`.
- No host port is published. The scanner is reachable only by containers on that network.
  If you need host access for debugging, add `-p 127.0.0.1:8001:8001`.
- The `seccomp`/`apparmor` flags are required for the bubblewrap PoC sandbox used by
  `verify_finding`. Without them verification reports `unavailable` — which means **the
  PoC did not run**, not that the code is safe. Never set `GSC_ALLOW_HOST_POC=1`.
- Confirm it is up: `docker logs artex-gsc` and
  `docker network inspect artex-sandbox_default`.

### 3.2 Register the MCP server in ARTEX

In the console:

1. Go to **System → MCP**.
2. Click **Add Server**.
3. Fill in:
   - **Transport:** `http (remote)`
   - **Name:** `gsc`
   - **Remote URL:** `http://artex-gsc:8001/mcp`
   - **Request headers:** `Authorization=Bearer <GSC_TOKEN>` (the token printed above)
4. Save, then click **Refresh** on the server entry.

The tool list should include `scan_repo`, `list_detectors`, `list_findings`,
`get_finding`, `verify_finding` and `doctor`.

> The MCP client permits RFC1918 addresses, so the container-to-container address works
> without extra allow-listing. It refuses loopback/link-local/metadata targets by default.

### 3.3 Make the MCP server reachable to the Worker agent

Registering the server is **not enough**. By default the `worker` agent only sees the
`api-recon` skill and **no MCP servers**, so the audit task will run with zero GSC tools
unless you grant visibility:

1. Go to **System → Agents**, open **worker**, and select:
   - the **MCP** tab → enable the `gsc` server;
   - the **Skill** tab → add the `gsc-sast` skill (if present in your install) alongside
     `api-recon`.
2. Save the agent.

Or do the same through the API:

```bash
TOKEN=...   # JWT from POST /api/auth/login
curl -sS -X PUT http://127.0.0.1:8787/api/agents/worker/visibility \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mcp":[3],"skill":["api-recon","gsc-sast"]}'   # 3 = MCP server id
```

Notes from the real run:

- MCP tools are surfaced to the agent as **deferred tools** named
  `mcp__gsc__scan_repo`, `mcp__gsc__verify_findings`, etc. They do not appear in the
  worker's direct tool schema; the agent unlocks them with `SearchExtraTools` and calls
  them with `ExecuteExtraTool`. Expect a little tool-discovery chatter in the activity
  log — that is normal.
- If the worker only talks about the filesystem and never scans, check its tool list
  first: a missing `gsc` visibility is the usual cause.
- Do **not pause** a task mid-run to “check on it”. Pausing interrupts the worker, and
  when the planner injects a real-time steering message (`steer_work`) it can briefly
  block a tool call. Let the task run and watch the log instead.

---

## 4. Create and run the audit task

Go to **Tasks → New task**.

| Field | Suggested value |
|---|---|
| **Name** | `SAST fixture smoke test` |
| **Description** | `Local source fixture mounted read-only in the GSC MCP server at /data/fixture. Files: python/vuln_sqli.py (SQLi seed), java/VulnXss.java (XSS seed), c/overflow.c (buffer overflow seed), safe/ (safe twins). This is a source-code audit; there is no live network target and no traffic capture is needed.` |
| **Goal** | `Use the gsc MCP tools to scan /data/fixture with scan_repo, review the candidates, verify each real finding with verify_finding, and record only confirmed vulnerabilities with report_finding (include vulnerable file, line, CWE, class, severity, PoC verdict and evidence). Do not report anything in safe/. Prove the goal once every confirmed finding is recorded.` |
| **LLM config chain** | Your configured profile |
| **Task scope** | Leave empty — there is no network target |

Leave traffic capture off (the default). Static source findings do not need captured
HTTP traffic; `report_finding` binding is optional for this case.

> **Goal gate:** ARTEX rejects goals shorter than 80 characters or that do not name a
> target (a URL, host, IP or filesystem path). The goal above passes because it names
> `/data/fixture`; for a targetless task include the literal marker `[targetless]`.

Click create, then watch the task progress in the UI, or follow the server log:

```bash
./artex-sandbox logs artex
```

If an approval card appears, read it before approving. With no task scope, any worker
attempt to reach the network is blocked by design; the audit should only need the GSC
MCP tools.

---

## 5. Confirm a successful vulnerability test

Open the task and check the **Findings** tab. A successful run has:

- findings for the SEEDED classes (SQL injection, XSS, buffer overflow, …);
- the correct file, line/function, CWE/class and severity on each;
- no findings pointing at `safe/` (false positives);
- the goal proved / task completed, with the evidence recorded via `report_finding`.

### What a real run produces (and why verification says `unverified`)

The GSC `scan_repo` tool performs **static analysis only** and attaches **no PoC** to its
findings. When the worker calls `verify_findings` on those candidates, every result comes
back:

```json
{"finding_key":"...","error_code":"UNAVAILABLE","reason":"no PoC attached to this finding"}
```

and `get_poc` returns `NOT_FOUND` (`no deterministic template and none persisted`). That
is expected for this workflow: it means **no runtime proof was attempted**, not that the
code is safe.

Findings recorded by the worker therefore look like:

| Field | Value |
|---|---|
| `status` | `pending` |
| `report_state` | `none` |
| `verification_status` | `unverified` (`no proof traffic bound`) |
| `evidence` | file + line + GSC rule + finding key, `verify_findings verdict: UNAVAILABLE`, `Proof basis: static-analysis (GSC scan_repo)` |
| `traffic_count` | `0` |

This is the honest outcome for a source-only audit with no live target. If you want
runtime `verified` findings, give the task a live target (the vulnerable app from
`examples/vulnerable-app/` or your own fixture app) and keep traffic capture on so a PoC
can be attempted — see [SAST-TESTING.md](SAST-TESTING.md) for the verification rubric.

### Observed results for the Flask + C fixture (`examples/vulnerable-app/`)

An ARTEX task (DeepSeek `deepseek-v4-pro`, remote mode over rootless Podman) against
`examples/vulnerable-app/` mounted at `/data/fixture` produced **7 recorded findings**,
all 7 seeded bugs, no safe-twin findings:

| # | Severity | Class | CWE | Location | GSC rule |
|---|---|---|---|---|---|
| 1 | critical | SQL Injection | CWE-89 | `app.py` 68–69 | `GS005` |
| 2 | high | Reflected XSS | CWE-79 | `app.py` 89 | `GS020` |
| 3 | critical | SSTI | CWE-94 | `app.py` 101 | `GS020` |
| 4 | high | OS Command Injection | CWE-78 | `app.py` 108 | `GS004` |
| 5 | high | Path Traversal | CWE-22 | `app.py` 118 | `GS037` |
| 6 | high | Insecure Deserialization (`pickle.loads`) | CWE-502 | `app.py` 131 | `GS037` |
| 7 | critical | Buffer Overflow (`strcpy`) | CWE-120 | `native/echo.c` 12 | `GS046` |

All 7 were `pending` / `unverified` with static-analysis proof basis, as described
above. The raw GSC scan (`--echelon 12`) also emits the known false positive
`GS025-debug_mode_implicit` on `app.run(...)` at `app.py:144` (Flask defaults to
`debug=False`); the ARTEX worker did not report it. The safe twins (`/user_safe`,
`/hello_safe`) produced no findings.

The goal was proved with an evidence fact referencing the scan, and the task reached
`done`. Inference cost for the whole run was roughly 800k prompt tokens, 39k completion
tokens and 700k cache reads — still modest, but plan for it when sizing a model budget.

### If the run did not succeed

| Symptom | Check |
|---|---|
| No MCP tools in **System → MCP** | `docker logs artex-gsc`; container is on `artex-sandbox_default`; URL is `http://artex-gsc:8001/mcp`; header is `Authorization=Bearer <token>` |
| MCP server shows tools, but the Worker never scans | **System → Agents → worker → MCP** must include `gsc` (see §3.3); default worker has skill `api-recon` and no MCP. Worker activity will show `mcp_count 0` |
| Worker keeps exploring the filesystem / “discovering tools” | The MCP tools are deferred (`mcp__gsc__*`) and unlocked via `SearchExtraTools` / `ExecuteExtraTool`; nudging it to call `mcp__gsc__scan_repo` on `/data/fixture` moves it along |
| `scan_repo` rejects the path | `GSC_ALLOWED_ROOTS=/data`; mount is `...:/data/fixture:ro`; ask the agent to scan `/data/fixture` |
| `scan_repo` misses SQL injection | Run the GSC CLI with `--echelon 12`; `GS005` lives in echelon 2 and default echelons may skip it |
| All `verify_findings` return `UNAVAILABLE` | Expected when no PoC is attached — check the reason string. `no PoC attached to this finding` means static-only; a sandbox failure shows up as a PoC execution error. Restart GSC with `--security-opt seccomp=unconfined --security-opt apparmor=unconfined` only if PoCs genuinely fail to run |
| Task paused accidentally, or a `record_fact` was blocked after steering | Pausing interrupts the worker; the planner's `steer_work` hook can reject one tool call. Resume (or let it retry) instead of recreating the task |
| Task rejected at create | Goal must be ≥80 chars and name a URL/host/IP/path, or include `[targetless]` |
| Task does nothing or stalls | LLM profile is configured and reachable (**System → LLM** connection test); `./artex-sandbox logs artex` |
| `No such image` when the task starts | `./artex-sandbox start` (pulls worker/egress images) or `./artex-sandbox upgrade` |
| Port/TLS/bind issues with the console | `./artex-sandbox doctor` |

Remember: `unavailable` is never evidence that the code is clean.

---

## Running under rootless Podman (no Docker)

The wizard and the stack work with Podman 5.x if the Docker CLI surface is available.
The recipe used for the real run:

1. Enable the rootless socket: `systemctl --user start podman.socket`
   (`unix:///run/user/1000/podman/podman.sock`).
2. Provide Compose v2: download the official `docker-compose` v2 binary and place a
   small `docker` shim on `PATH` that sets `DOCKER_HOST` to the Podman socket, forwards
   `docker compose` to the Compose binary, and maps `docker info`/`docker image inspect`
   onto `podman`. The wizard only accepts a real Compose v2 (`docker compose` or
   `docker-compose` v2+); the distro `compose` package (Run-Mailcap) does not qualify.
3. Pull short-name images with the full registry prefix when pinning digests, e.g.
   `docker.io/library/postgres:16-alpine@sha256:...`; otherwise Podman rejects
   `postgres@sha256:...` with “short-name did not resolve”.
4. In the state directory's `.env` (generated by the wizard), point ARTEX at Podman:

   ```bash
   ARTEX_DOCKER_SOCK=/run/user/1000/podman/podman.sock
   ARTEX_HOST_WORKSPACE_ROOT=<state-dir>/data/tasks
   ARTEX_HOST_AUDIT_ROOT=<state-dir>/data/egress-audit
   ```

5. The compose project stays `artex-sandbox` (`ARTEX_SANDBOX_PROJECT`), so networks are
   `artex-sandbox_default`, `..._runner-net`, `..._capture-net`, `..._egress-net` and
   containers are `artex-sandbox-artex-1`, etc. Attach the GSC scanner to
   `artex-sandbox_default` exactly as with Docker.
6. `./artex-sandbox logs artex` follows the log and will not return; use
   `podman logs --tail 80 artex-sandbox-artex-1` in scripts.

Keep `podman-state/.env` out of version control — it holds the database password, the
runner token and your LLM API key.

---

## Key ideas to remember (and what a test costs)

The non-negotiables for a meaningful test:

1. **Always pair a vulnerable file with a safe twin.** Detection alone rewards noisy
   scanners; the safe twin measures false positives. Score each language × class × era
   cell separately.
2. **Keep an explicit ground truth** (file, line, class, CWE, severity) — ideally a
   `manifest.json` — so results can be compared mechanically between scanner versions,
   models and prompts.
3. **Pin the scanner image by digest** and record the detections echelon (`--echelon 12`
   for GSC; `GS005` SQLi is in echelon 2). Unpinned tags make runs incomparable.
4. **Grant the Worker the scanner MCP server and skill** before starting the task, and
   state the scan path in the task goal. Default worker visibility has no MCP servers.
5. **Read verification honestly.** `verified` means a PoC ran and reproduced the bug;
   `unavailable` means no PoC was attempted (or the sandbox failed) — it is never
   evidence of safety. A static scan with no PoC recorded yields `unverified` findings
   with a static-analysis proof basis.
6. **Run the same task twice** when evaluating reliability: a finding that appears once
   and not the next time is a nondeterminism problem, not a detection.

### Token and cost budget

A real ARTEX run is an LLM agent loop, so cost scales with **turns and tool calls**, not
just with source size. From the observed run (7-file Flask+C fixture, DeepSeek
`deepseek-v4-pro`, full scan + report flow):

| Metric | Observed |
|---|---|
| Prompt tokens | ~801,000 |
| Completion tokens | ~39,000 |
| Cache reads | ~700,000 |
| Findings recorded | 7 |
| Outcome | goal proved, task `done` |

Practical ways to control it:

- **Start with a tiny fixture** (one or two files per class) and a cheap/fast model to
  validate the pipeline; switch to a stronger model only for the full matrix or for
  judging weak findings. The provider is just a config change.
- **Give the goal a precise scan path and deliverable** (e.g. “scan `/data/fixture`
  with `scan_repo`, record only confirmed findings”). Vague goals cause filesystem
  wandering and repeated tool discovery, which is where the prompt tokens go.
- **Avoid redundant runs.** `scan_repo` results are cached in the task context; asking
  the agent to rescan repeatedly or to verify everything twice inflates cost with no new
  information.
- **One fixture per task**, and keep traffic capture off for source-only audits — an
  attached live target plus capture can multiply tool calls and tokens.
- **Check token usage after a run** (the task metadata/console reports prompt,
  completion and cache-read counts) before scaling the corpus, and estimate budget per
  task × tasks per CI run. Cache reads are billed at a lower rate on most providers, but
  they are still the bulk of the numbers above.

---

## Expanding the corpus

Add one vulnerable/safe pair per cell, then repeat the same task with the new fixture path.
Keep the direct cases first; add harder shapes (interprocedural, stored/second-order,
wrong-context sanitizer, framework-safe twins) afterwards.

| Language | Seed ideas | Expected classes |
|---|---|---|
| PHP | `mysqli_query` concatenation; `echo $_GET` | SQLi (CWE-89), XSS (CWE-79) |
| Go | `db.Query(fmt.Sprintf(...))`; `text/template` rendered as HTML | SQLi, XSS |
| Kotlin | raw JDBC `createStatement` + concatenation | SQLi |
| Rust | `format!` query against SQLite; `unsafe` copy into raw slice | SQLi, memory safety |
| Swift | `WKWebView.loadHTMLString` with request/URL input; unsafe pointer copy | XSS, memory safety |
| C++ | `strcpy`/`sprintf` into fixed array; off-by-one loop; use-after-free | buffer overflow / memory safety |
| Java | JSP scriptlet `out.println(request…)`; raw JDBC query | XSS, SQLi |
| Python | Flask SQL string concat; `render_template_string(user_input)`; `pickle.loads` | SQLi, SSTI, deserialization |
| Legacy | Python 2.7, PHP 5.x `mysql_*`, Java 8 JSP scriptlets, C89 macros | parser/dialect coverage |

Minimum test discipline:

- **Safe twins are mandatory** — measure false positives, not just detections.
- Record `language × class × era` results separately.
- Check detection, sink location, CWE/class, severity, verification outcome and duplicates.
- For a broader scanner evaluation (public benchmarks, real-CVE before/after pairs,
  recall/precision/FPR metrics, report template), see the companion
  [SAST testing guide](SAST-TESTING.md).

---

## Cleanup

```bash
docker rm -f artex-gsc
docker volume rm gsc-state
rm -rf ~/artex-sast-fixture
./artex-sandbox reset        # removes containers, volumes, data/, keys/ and .env
```
