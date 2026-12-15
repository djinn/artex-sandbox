# artex-sandbox

**A guided, self-contained wizard for getting started with [ARTEX](https://github.com/BaaRai/ARTEX).**

`artex-sandbox` starts ARTEX from the published GHCR images with a bundled PostgreSQL,
generates every required secret, configures an LLM provider (Anthropic, OpenAI, an
OpenAI-compatible endpoint, or local Ollama), waits for a healthy console, and prints
the one-time setup token. No local build, Go/Node toolchain, or ARTEX checkout is needed.

---

<div align="center">

## Test for SQL injection, XSS, buffer overflows and other security risks

**From `./artex-sandbox` to a confirmed, verified vulnerability finding — step by step.**

Scans your source code for **SQL injection**, **XSS**, **buffer overflows** and other
security risks. SAST for **modern and legacy code** — **Kotlin, Swift, Rust, Go, C/C++,
Java, PHP, Python and more**.

**[→ Follow the step-by-step testing guide: TESTING.md](TESTING.md)**

Start the sandbox, mount a deliberately vulnerable fixture, connect a SAST scanner over
MCP, and run an audit task that records verified findings.

[Scanner evaluation methodology, benchmarks and metrics →](SAST-TESTING.md)

</div>

---

## Quick start

Requirements:

- Docker Engine 24+ or Docker Desktop, with the Docker Compose **v2** plugin
  (Docker Desktop includes it)
- `git`
- Ports **8787** (console) and **8788** (recording proxy) free, or pick another console
  port in the wizard
- ~several GB of disk for the five ARTEX/PostgreSQL images
- Optional: `curl` for host-side health checks

```bash
git clone https://github.com/djinn/artex-sandbox.git
cd artex-sandbox
./artex-sandbox
```

The wizard asks only a few questions:

1. **Console port** — default `8787` (the recording proxy uses `port + 1`)
2. **Bind address** — default `127.0.0.1` (this machine only); `0.0.0.0` exposes the
   console on your network
3. **Image tag** — default pinned `0.7.2`; enter `latest` to float
4. **LLM provider** — Anthropic, OpenAI, OpenAI-compatible endpoint, local Ollama, or
   skip and configure later in the UI

It then pulls every image the runner needs (including the per-task worker and egress
proxy), starts the stack, waits for `/api/health`, and prints:

```text
============================================================
  ARTEX sandbox is ready
============================================================
  Console:     http://localhost:8787
  Setup token: <one-time token>   (one-time, printed at startup)
...
```

Open the console, paste the setup token, choose a password (at least 12 characters),
and create your first task.

> **What the setup token is for:** it claims a brand-new instance on first visit.
> After you set the password, the token is no longer valid. It is never written to the
> ARTEX log sink; it is read only from the container's startup output.

---

## First task checklist

- If you skipped LLM configuration, open **System → LLM** (or add keys to `.env` and run
  `./artex-sandbox restart`).
- Traffic capture is **off by default**. Findings that prove a web goal need captured
  HTTP evidence; enable traffic capture in **System → Settings** (and agent traffic
  binding for self-hosted models — see [ARTEX's local models guide](https://github.com/BaaRai/ARTEX/blob/main/docs/local-models.md)).
- Create a task with a target and a goal, then start it.

---

## Commands

| Command | What it does |
|---|---|
| `./artex-sandbox` | Interactive wizard; if `.env` already exists, starts the existing stack |
| `./artex-sandbox status` | Saved configuration (secrets redacted), containers, and health |
| `./artex-sandbox logs [service]` | Follow logs for the whole stack or one service (`artex`, `postgres`, `artex-runner`) |
| `./artex-sandbox token` | Print the pending first-run setup token |
| `./artex-sandbox doctor` | Check Docker, Compose, images, containers, and `/api/health` |
| `./artex-sandbox start` / `stop` / `restart` | Control the stack; data is preserved |
| `./artex-sandbox upgrade [tag]` | Pull a new ARTEX image tag and recreate the stack |
| `./artex-sandbox config` | Show saved configuration with secrets redacted |
| `./artex-sandbox reset` | Delete containers, volumes, `data/`, `keys/` and `.env` |

State (`.env`, `data/`, `keys/`) lives in the repository directory by default. Use
`--dir DIR` to keep the state somewhere else; the compose files are copied there.

### Non-interactive use

```bash
# Accept defaults, no prompts
./artex-sandbox --yes

# Provide the provider/key up front
./artex-sandbox --llm anthropic --api-key sk-ant-... --yes

# Local OpenAI-compatible server (LM Studio, vLLM, llama-server, ...)
./artex-sandbox --llm openai-compatible \
  --base-url http://host.docker.internal:1234/v1 --model my-model --yes

# Local Ollama; the wizard queries http://127.0.0.1:11434 for installed models
./artex-sandbox --llm ollama --model llama3.1 --yes

# Write configuration only, do not pull or start
./artex-sandbox --yes --no-start --dir ./my-artex
```

If `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is set in your shell and `--llm` is omitted,
the non-interactive wizard uses it automatically.

### Options

```text
--dir DIR         State directory (default: directory of this script)
--port PORT       Console port (default 8787; proxy uses PORT+1)
--bind ADDR       Console bind address (default 127.0.0.1)
--tag TAG         ARTEX image tag (default 0.7.2; latest floats)
--llm PROVIDER    anthropic | openai | openai-compatible | ollama | skip
--api-key KEY     API key for the selected provider
--model MODEL     Model name for the selected provider
--base-url URL    Base URL for openai-compatible or ollama
-y, --yes         Non-interactive: accept defaults, never prompt
--no-start        Write configuration only
--no-open         Do not open the console URL in a browser
```

---

## LLM configuration notes

| Provider | What the wizard writes to `.env` |
|---|---|
| Anthropic | `ANTHROPIC_API_KEY`, `ARTEX_LLM_PROVIDER=anthropic`, optional `ARTEX_LLM_MODEL` |
| OpenAI | `OPENAI_API_KEY`, `ARTEX_LLM_PROVIDER=openai`, optional `ARTEX_LLM_MODEL` |
| OpenAI-compatible | `OPENAI_API_KEY`, `ARTEX_LLM_PROVIDER=openai`, `ARTEX_LLM_BASE_URL`, `ARTEX_LLM_MODEL` |
| Ollama | `ARTEX_LLM_PROVIDER=ollama`, `ARTEX_LLM_MODEL`, `ARTEX_LLM_BASE_URL=http://host.docker.internal:11434/v1`, `ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434` |
| Skip | no provider; add one in **System → LLM** later |

- **Base URL rules:** Anthropic takes the host without `/v1`; OpenAI-format providers
  take a URL ending in `/v1` (ARTEX appends `/chat/completions`).
- **Local endpoints:** ARTEX gates the model-list fetch and connection test for private
  addresses. The wizard automatically adds the endpoint to `ARTEX_LLM_PRIVATE_ENDPOINTS`
  when the base URL host is `host.docker.internal`, `localhost`, or a private RFC1918
  address.
- **Ollama from the container:** the bundled compose file adds
  `host.docker.internal:host-gateway` to the `artex` service, so Ollama on the host is
  reachable on native Linux as well as Docker Desktop. Make sure Ollama is listening on
  an interface the container can reach (e.g. `OLLAMA_HOST=0.0.0.0:11434` if needed).
- **Self-hosted models:** see
  [our guide to making an open-weight model finish by proof](https://github.com/BaaRai/ARTEX/blob/main/docs/local-models.md).

---

## How it maps to ARTEX

The bundled [`docker-compose.yml`](docker-compose.yml) is derived from ARTEX's
[`docker-compose.ghcr.yml`](https://github.com/BaaRai/ARTEX/blob/main/docker-compose.ghcr.yml),
with three small adaptations for the sandbox:

1. The default image tag is pinned to a release (`0.7.2`).
2. Host ports are configurable (`ARTEX_HTTP_PORT`, `ARTEX_PROXY_PORT`).
3. `artex` gets `host.docker.internal:host-gateway` so the wizard's Ollama option works
   on native Linux too.

It runs five images:

| Service | Image |
|---|---|
| `postgres` | `postgres:16-alpine` |
| `artex` | `ghcr.io/baarai/artex:<tag>` |
| `artex-runner` | `ghcr.io/baarai/artex-runner:<tag>` |
| `artex-worker` (per task) | `ghcr.io/baarai/artex-worker:<tag>` |
| `artex-egress-proxy` (per task) | `ghcr.io/baarai/artex-egress-proxy:<tag>` |

The wizard pulls the worker and egress proxy with
`docker compose --profile build-only pull` before starting, so the first task does not
fail with `No such image`.

### Docker Desktop

On Docker Desktop (macOS, Windows, or Linux) the agent-isolation self-test cannot use
host bind mounts for `/app/data` and `/app/keys`. `docker-compose.desktop.yml` swaps
them for Docker-managed named volumes, and the wizard selects it automatically when it
detects Docker Desktop or a Windows/macOS host (recorded as
`ARTEX_SANDBOX_DESKTOP=1` in `.env`).

### Security defaults

- The console binds `127.0.0.1` by default. Only set `--bind 0.0.0.0` behind a firewall
  or reverse proxy.
- `POSTGRES_PASSWORD` and `ARTEX_RUNNER_TOKEN` are randomly generated per install;
  `.env` is written with mode `600`.
- Isolation (`ARTEX_SANDBOX=required`), scope gates, approvals, the egress proxy and the
  untrusted-output boundary are the ARTEX defaults and are not weakened by the wizard.
- `reset` removes the database volume, `data/`, `keys/` and `.env`; there is no undo.

---

## Data, backups and updates

| Path | Contents |
|---|---|
| `.env` | Generated secrets, ports, image tag, LLM configuration |
| `data/` | ARTEX runtime data (traffic index, task files, transcripts) |
| `keys/` | JWT/secret keys generated on first start — back these up with the database |

Named volumes `pgdata` (and `data`, `keys` in Docker Desktop mode) hold the database
and state. Back up `data/`, `keys/`, `.env`, and the `pgdata` volume together.

```bash
./artex-sandbox upgrade          # prompts for latest or a specific tag
./artex-sandbox upgrade 0.7.2    # pin a release
```

---

## Troubleshooting

Run the built-in checks first:

```bash
./artex-sandbox doctor
./artex-sandbox status
./artex-sandbox logs artex
```

Common cases:

- **Docker daemon not reachable** — start Docker Desktop or run
  `sudo systemctl start docker`.
- **Port already in use** — rerun with `--port 9000` (proxy becomes `9001`), or stop the
  process using the port (`ss -ltnp | grep 8787`).
- **`artex` container restarts in a loop** — on Docker Desktop or a Windows/WSL mount,
  make sure `ARTEX_SANDBOX_DESKTOP=1` is in `.env` (the wizard sets it; if you copied
  files between machines, run `./artex-sandbox reset` and rerun the wizard).
- **SELinux denies access to `./data` or `./keys`** — the upstream SELinux overlay is not
  included here; use the ARTEX repository's `docker-compose.selinux.yml` for enforcing
  SELinux hosts.
- **`No such image` when starting a task** — run `./artex-sandbox start` (it pulls the
  worker/egress images when missing) or `./artex-sandbox upgrade`.
- **Lost the setup token** — `./artex-sandbox token` reads it from the current container
  logs while no password is set.

For ARTEX itself (model setup, sandbox behavior, features, security), see the
[ARTEX repository](https://github.com/BaaRai/ARTEX) and its
[install guide](https://github.com/BaaRai/ARTEX/blob/main/INSTALL.md).

---

## Testing a full scan

For a step-by-step walkthrough from a fresh sandbox to a confirmed vulnerability finding
(source fixture, GSC SAST over MCP, task run and verification), see
[TESTING.md](TESTING.md).

## Development

```bash
bash -n artex-sandbox      # syntax check
bash tests/smoke.sh        # offline tests with stub docker/curl (no daemon needed)
```

The test suite verifies the generated `.env`, secret handling, LLM provider variants,
Docker Desktop overlay selection, token extraction, doctor output, upgrade and reset.

## License

MIT — see [LICENSE](LICENSE).
