#!/usr/bin/env bash
# Offline smoke tests for artex-sandbox. Uses stub docker and curl binaries so
# no Docker daemon or network access is required.
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="$REPO_DIR/artex-sandbox"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/artex-sandbox-test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

PASS=0
FAIL=0
pass() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1" >&2; }
assert_eq() { # assert_eq NAME GOT WANT
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (got '$2', want '$3')"; fi
}
assert_contains() { # assert_contains NAME FILE PATTERN
  if grep -qF -- "$3" "$2" 2>/dev/null; then pass "$1"; else fail "$1 (missing '$3' in $2)"; fi
}
assert_not_contains() {
  if grep -qF -- "$3" "$2" 2>/dev/null; then fail "$1 (unexpected '$3' in $2)"; else pass "$1"; fi
}
assert_file() { if [ -f "$2" ]; then pass "$1"; else fail "$1 (missing $2)"; fi; }
assert_no_file() { if [ -e "$2" ]; then fail "$1 (should not exist: $2)"; else pass "$1"; fi; }

# ── stubs ────────────────────────────────────────────────────────────────────
BIN="$WORK/bin"
mkdir -p "$BIN"

cat > "$BIN/docker" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${FAKE_DOCKER_LOG:-/dev/null}"
if [ "$1" = "info" ]; then
  case "$*" in
    *--format*) printf '%s\n' "${FAKE_DOCKER_OS:-Docker Engine - Community}" ;;
    *) printf 'Server Version: fake\n' ;;
  esac
  exit 0
fi
if [ "$1" = "compose" ]; then
  args=" $* "
  case "$args" in
    *" logs "*) printf '2026/12/15 10:00:00 [auth] no admin password is set. Setup token for the /setup page: TESTTOKEN123\n' ;;
    *" ps --status running --services "*) printf 'postgres\nartex\nartex-runner\n' ;;
  esac
  exit 0
fi
if [ "$1" = "image" ]; then
  exit "${FAKE_DOCKER_MISSING_IMAGE:-0}"
fi
exit 0
EOF

cat > "$BIN/curl" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  *"/api/health"*) printf '{"ok":true}\n'; exit 0 ;;
  *"11434/api/tags"*)
    if [ -n "${FAKE_OLLAMA_TAGS:-}" ]; then printf '%s\n' "$FAKE_OLLAMA_TAGS"; exit 0; fi
    exit 22 ;;
esac
exit 0
EOF
chmod +x "$BIN/docker" "$BIN/curl"

export PATH="$BIN:$PATH"
export FAKE_DOCKER_LOG="$WORK/docker.log"
export ANTHROPIC_API_KEY=""
export OPENAI_API_KEY=""
: > "$FAKE_DOCKER_LOG"

# ── 1. config-only bootstrap defaults ────────────────────────────────────────
printf '\n[1] wizard defaults (--yes --no-start)\n'
S1="$WORK/s1"
"$SCRIPT" --yes --no-start --dir "$S1" --port 18787 >"$WORK/out1" 2>&1 || { cat "$WORK/out1"; fail "wizard exited nonzero"; }
assert_file "compose file copied" "$S1/docker-compose.yml"
assert_file "desktop overlay copied" "$S1/docker-compose.desktop.yml"
assert_file ".env written" "$S1/.env"
assert_eq ".env mode is 600" "$(stat -c %a "$S1/.env")" "600"
assert_contains "HTTP port set" "$S1/.env" "ARTEX_HTTP_PORT=18787"
assert_contains "proxy port is port+1" "$S1/.env" "ARTEX_PROXY_PORT=18788"
assert_contains "bind defaults to loopback" "$S1/.env" "ARTEX_BIND_ADDR=127.0.0.1"
assert_contains "default image tag pinned" "$S1/.env" "ARTEX_IMAGE_TAG=0.7.2"
assert_contains "desktop flag recorded" "$S1/.env" "ARTEX_SANDBOX_DESKTOP=0"
assert_contains "LLM skipped by default" "$S1/.env" "# No provider configured yet"
PG1="$(grep '^POSTGRES_PASSWORD=' "$S1/.env" | cut -d= -f2-)"
RT1="$(grep '^ARTEX_RUNNER_TOKEN=' "$S1/.env" | cut -d= -f2-)"
if [ -n "$PG1" ] && [ -n "$RT1" ] && [ "$PG1" != "$RT1" ]; then pass "secrets generated and distinct"; else fail "secrets generated and distinct"; fi
assert_no_file "no data dir created when --no-start" "$S1/data"

# Re-running on an existing state dir preserves the generated secrets.
"$SCRIPT" --yes --no-start --dir "$S1" >"$WORK/out1b" 2>&1 || true
assert_eq "existing secrets preserved" "$(grep '^POSTGRES_PASSWORD=' "$S1/.env" | cut -d= -f2-)" "$PG1"
assert_contains "existing install detected" "$WORK/out1b" "Existing ARTEX sandbox configuration found"

# ── 2. LLM provider options ──────────────────────────────────────────────────
printf '\n[2] LLM provider configuration\n'
S2="$WORK/s2"
"$SCRIPT" --yes --no-start --dir "$S2" --llm anthropic --api-key "sk-ant-test" --model "claude-test" >/dev/null 2>&1
assert_contains "anthropic key" "$S2/.env" "ANTHROPIC_API_KEY=sk-ant-test"
assert_contains "anthropic provider" "$S2/.env" "ARTEX_LLM_PROVIDER=anthropic"
assert_contains "anthropic model" "$S2/.env" "ARTEX_LLM_MODEL=claude-test"

S3="$WORK/s3"
"$SCRIPT" --yes --no-start --dir "$S3" --llm openai --api-key "sk-openai-test" >/dev/null 2>&1
assert_contains "openai key" "$S3/.env" "OPENAI_API_KEY=sk-openai-test"
assert_contains "openai provider" "$S3/.env" "ARTEX_LLM_PROVIDER=openai"

S4="$WORK/s4"
"$SCRIPT" --yes --no-start --dir "$S4" --llm openai-compatible \
  --base-url "https://api.example.com/v1" --api-key "key-4" --model "model-4" >/dev/null 2>&1
assert_contains "compatible base url" "$S4/.env" "ARTEX_LLM_BASE_URL=https://api.example.com/v1"
assert_contains "compatible provider is openai" "$S4/.env" "ARTEX_LLM_PROVIDER=openai"
assert_not_contains "public URL adds no private endpoint" "$S4/.env" "ARTEX_LLM_PRIVATE_ENDPOINTS"

S5="$WORK/s5"
"$SCRIPT" --yes --no-start --dir "$S5" --llm openai-compatible \
  --base-url "http://host.docker.internal:1234/v1" --model "local-model" >/dev/null 2>&1
assert_contains "private base url allowlisted" "$S5/.env" "ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:1234"

S6="$WORK/s6"
FAKE_OLLAMA_TAGS='{"models":[{"name":"llama3.1:latest"},{"name":"qwen2.5-coder:7b"}]}' \
  "$SCRIPT" --yes --no-start --dir "$S6" --llm ollama >/dev/null 2>&1
assert_contains "ollama provider" "$S6/.env" "ARTEX_LLM_PROVIDER=ollama"
assert_contains "ollama base url" "$S6/.env" "ARTEX_LLM_BASE_URL=http://host.docker.internal:11434/v1"
assert_contains "ollama private endpoint" "$S6/.env" "ARTEX_LLM_PRIVATE_ENDPOINTS=host.docker.internal:11434"
assert_contains "ollama model auto-picked from local API" "$S6/.env" "ARTEX_LLM_MODEL=llama3.1:latest"

S7="$WORK/s7"
ANTHROPIC_API_KEY="sk-env-key" "$SCRIPT" --yes --no-start --dir "$S7" >/dev/null 2>&1
assert_contains "env ANTHROPIC_API_KEY auto-detected" "$S7/.env" "ANTHROPIC_API_KEY=sk-env-key"
assert_contains "env provider set" "$S7/.env" "ARTEX_LLM_PROVIDER=anthropic"

S8="$WORK/s8"
"$SCRIPT" --yes --no-start --dir "$S8" --llm openai --api-key 'sk-#weird$key' >/dev/null 2>&1
assert_contains "special characters quoted/escaped" "$S8/.env" 'OPENAI_API_KEY="sk-#weird$$key"'

# ── 3. full bootstrap with stub Docker ───────────────────────────────────────
printf '\n[3] full wizard start, token, status, doctor, stop, start\n'
: > "$FAKE_DOCKER_LOG"
S9="$WORK/s9"
"$SCRIPT" --yes --dir "$S9" --port 18787 >"$WORK/out9" 2>&1 || { cat "$WORK/out9"; fail "full bootstrap exited nonzero"; }
assert_contains "prints ready banner" "$WORK/out9" "ARTEX sandbox is ready"
assert_contains "prints setup token" "$WORK/out9" "TESTTOKEN123"
assert_contains "pull includes build-only profile" "$FAKE_DOCKER_LOG" "--profile build-only pull"
assert_contains "up -d called" "$FAKE_DOCKER_LOG" "up -d"
if [ -d "$S9/data" ]; then pass "data dir created"; else fail "data dir created"; fi
if [ -d "$S9/keys" ]; then pass "keys dir created"; else fail "keys dir created"; fi

TOKEN_OUT="$("$SCRIPT" token --dir "$S9" 2>/dev/null)"
assert_eq "token command prints token" "$TOKEN_OUT" "TESTTOKEN123"

"$SCRIPT" status --dir "$S9" >"$WORK/status9" 2>&1 || true
assert_contains "status shows health" "$WORK/status9" "is healthy"
assert_contains "status redacts secrets" "$WORK/status9" "POSTGRES_PASSWORD=******** (set)"

"$SCRIPT" doctor --dir "$S9" >"$WORK/doc9" 2>&1
assert_contains "doctor passes" "$WORK/doc9" "All checks passed"

: > "$FAKE_DOCKER_LOG"
"$SCRIPT" stop --dir "$S9" >/dev/null 2>&1
assert_contains "stop calls compose down" "$FAKE_DOCKER_LOG" "down --remove-orphans"

"$SCRIPT" start --dir "$S9" >"$WORK/start9" 2>&1 || { cat "$WORK/start9"; fail "start exited nonzero"; }
assert_contains "start waits for health" "$WORK/start9" "ARTEX is up"

"$SCRIPT" restart --dir "$S9" >/dev/null 2>&1 || fail "restart exited nonzero"

# ── 4. Docker Desktop overlay auto-selection ─────────────────────────────────
printf '\n[4] Docker Desktop overlay\n'
: > "$FAKE_DOCKER_LOG"
S10="$WORK/s10"
FAKE_DOCKER_OS="Docker Desktop 4.40" "$SCRIPT" --yes --dir "$S10" --port 18797 >/dev/null 2>&1 || fail "desktop bootstrap exited nonzero"
assert_contains "desktop marker stored" "$S10/.env" "ARTEX_SANDBOX_DESKTOP=1"
assert_contains "desktop overlay passed to compose" "$FAKE_DOCKER_LOG" "docker-compose.desktop.yml"
: > "$FAKE_DOCKER_LOG"
FAKE_DOCKER_OS="Docker Desktop 4.40" "$SCRIPT" stop --dir "$S10" >/dev/null 2>&1
assert_contains "overlay remembered on later commands" "$FAKE_DOCKER_LOG" "docker-compose.desktop.yml"

# ── 5. upgrade and reset ─────────────────────────────────────────────────────
printf '\n[5] upgrade and reset\n'
: > "$FAKE_DOCKER_LOG"
"$SCRIPT" upgrade latest --dir "$S9" >/dev/null 2>&1 || fail "upgrade exited nonzero"
assert_contains "upgrade updates tag" "$S9/.env" "ARTEX_IMAGE_TAG=latest"
assert_contains "upgrade pulls with profile" "$FAKE_DOCKER_LOG" "--profile build-only pull"
assert_contains "upgrade recreates stack" "$FAKE_DOCKER_LOG" "up -d --remove-orphans"

: > "$FAKE_DOCKER_LOG"
"$SCRIPT" reset --yes --dir "$S9" >/dev/null 2>&1 || fail "reset exited nonzero"
assert_no_file "reset removes .env" "$S9/.env"
assert_no_file "reset removes data dir" "$S9/data"
assert_no_file "reset removes keys dir" "$S9/keys"
assert_contains "reset removes volumes" "$FAKE_DOCKER_LOG" "down -v --remove-orphans"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" = "0" ]
