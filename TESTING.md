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

- findings for the seeded SQL injection, XSS and buffer overflow;
- the correct file, line/function, CWE/class and severity on each;
- a **verified** PoC verdict (not `unavailable`) or an explicit static proof basis with
  the file:line trace in the evidence;
- no findings pointing at `safe/` (false positives);
- the goal proved / task completed, with a report containing the finding summary.

Open each finding to confirm the report includes the report sections and the evidence
that backs it. The exact rule names and severity labels are scanner-defined; what matters
is the class, location and verification outcome.

### If the run did not succeed

| Symptom | Check |
|---|---|
| No MCP tools in **System → MCP** | `docker logs artex-gsc`; container is on `artex-sandbox_default`; URL is `http://artex-gsc:8001/mcp`; header is `Authorization=Bearer <token>` |
| `scan_repo` rejects the path | `GSC_ALLOWED_ROOTS=/data`; mount is `...:/data/fixture:ro`; ask the agent to scan `/data/fixture` |
| Findings have `unavailable` verification | Restart GSC with `--security-opt seccomp=unconfined --security-opt apparmor=unconfined`; check `docker logs artex-gsc` |
| Task does nothing or stalls | LLM profile is configured and reachable (**System → LLM** connection test); `./artex-sandbox logs artex` |
| `No such image` when the task starts | `./artex-sandbox start` (pulls worker/egress images) or `./artex-sandbox upgrade` |
| Port/TLS/bind issues with the console | `./artex-sandbox doctor` |

Remember: `unavailable` is a sandbox/verification problem, never evidence that the code
is clean.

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
