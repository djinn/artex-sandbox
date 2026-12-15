# Testing a SAST scanner

How to test a static application security testing (SAST) product whose claim is:

> Scans your source code for SQL injection, XSS, buffer overflows and other security risks.
> SAST for modern and legacy code. Kotlin, Swift, Rust, Go, C(++), Java, PHP, Python, etc.

The goal is not to prove the scanner finds one demo bug. It is to measure what it finds,
what it misses, and what it falsely reports, per **language × vulnerability class × code
style**, with enough reproducibility that two scanner versions or two vendors can be
compared fairly.

Test the product against its claims, not against its marketing demo. Every finding in the
report should be traceable to a ground-truth case and a raw scanner result (SARIF, JSON, or
plain text).

---

## 1. Scope the claims into a test matrix

Write the claims down as rows and columns before running anything:

- **Languages:** Kotlin, Swift, Rust, Go, C, C++, Java, PHP, Python — plus the "etc."
  (JavaScript/TypeScript, C#, Ruby, Scala, Objective-C, COBOL, Perl, VB/VBScript,
  Classic ASP, shell, SQL, YAML/IaC).
- **Vulnerability classes:** SQL injection, cross-site scripting (reflected, stored, DOM),
  buffer overflow and memory safety, command injection, path traversal, SSTI, unsafe
  deserialization, SSRF/XXE, hardcoded secrets, authentication/authorization logic.
- **Code eras:** modern (Go modules, Rust editions, Kotlin, Swift, TypeScript, current
  Python/PHP) and legacy (Python 2.7, PHP 5.x, Java 6/8, JSP, C89/C99/C++98, Perl 5,
  Classic ASP, COBOL, mixed monoliths with generated code).
- **Scan modes:** full repository, git diff / PR scan, incremental re-scan, single file,
  CI exit codes and severity thresholds, suppression/ignore files.

Make a grid: each filled cell needs at least one vulnerable case and one safe twin.
Cells that the product claims but does not support are still test results — record "not
detected" or "not supported" explicitly instead of silently dropping the cell.

### Class applicability by language

Not every class applies everywhere. A buffer-overflow test in Python or Java is usually a
false expectation; memory safety in Rust is confined to `unsafe`, FFI, and dependency
boundaries. Cover the classes a language can actually express, plus near-misses that a
noisy scanner may flag.

| Language | Primary classes to test | Notes |
|---|---|---|
| C / C++ | buffer overflow (stack/heap), use-after-free, double free, format string, integer overflow, command injection, SQLi via DB APIs, path traversal | Legacy dialects (C89, C++98), macros, function pointers, build flags |
| Java | SQLi, XSS (JSP/servlet/Spring), deserialization, path traversal, XXE, command injection | Legacy: JSP scriptlets, raw JDBC, Struts 1; modern: Spring Boot, JPA |
| Kotlin | SQLi, XSS in templates, intent/redirect issues, deserialization, path traversal | Interop with Java libraries and Android entry points |
| PHP | SQLi, XSS, LFI/RFI, command injection, `unserialize`, SSTI | PHP 5.x legacy vs PHP 8; frameworks vs raw `mysql_*`/`mysqli` |
| Python | SQLi, XSS (Jinja/Django), command injection, `pickle`/`yaml.load`, SSTI, path traversal | Python 2.7 vs 3.x; raw DB-API vs ORM; Flask/Django escape rules |
| Go | SQLi (string-built queries), XSS (`text/template` as HTML, `template.HTML`), command injection, path traversal, SSRF | Memory bugs usually only through `unsafe`/cgo; concurrency data races are a separate class |
| Rust | SQLi, XSS in server-rendered templates, command injection, path traversal, deserialization | Memory safety only via `unsafe`, raw pointers, FFI, and `unsafe` dependencies |
| Swift | SQLi, XSS in WebKit/`WKWebView`, path traversal, unsafe pointer/FFI memory bugs | iOS/macOS entry points (URL schemes, deep links, IPC) |
| JavaScript/TypeScript | XSS (DOM sinks), prototype pollution, SQLi, command injection, path traversal, ReDoS | Bundled/minified code, JSX, Node vs browser |

---

## 2. Know what a finding has to contain

Before testing, agree on what counts as a correct result:

1. **Detection** — a finding is emitted for the vulnerable case.
2. **Location** — the reported file and line (or enclosing function) match the ground-truth
   sink, not just the file.
3. **Classification** — CWE and vulnerability class match the ground truth (CWE-89 for
   SQLi, CWE-79 for XSS, CWE-787/120/122 for buffer overflows).
4. **Severity** — within one level of the expected severity, or at least not "informational"
   for a high-impact flaw.
5. **Actionability** — the finding names the source/sink pair and enough data-flow context
   that a developer can triage it without re-running the tool.
6. **No duplicate noise** — one root cause is one finding, or duplicates are clearly grouped.

A scanner that reports the right file but the wrong function, or reports a "SQL injection"
in a parameterized query, fails the corresponding quality gate even if the file was touched.

---

## 3. Build the test corpus

Use three layers. Hand-written cases give precision and explain failures; public benchmarks
give scale and comparability; real CVEs give realism.

### 3.1 Layer 1 — hand-written micro-corpus (required)

One directory per language, one subdirectory per vulnerability class, always paired:

```text
corpus/
  python/
    sqli-001/
      vulnerable/app.py       # ground truth: vulnerable at app.py:14
      safe/app.py             # prepared statement / ORM twin
      manifest.json
    xss-001/
      vulnerable/app.py
      safe/app.py
  c/
    buffer-overflow-001/
      vulnerable/main.c
      safe/main.c
  go/sqli-001/ ...
  java/xss-001/ ...
  php/sqli-001/ ...
  kotlin/sqli-001/ ...
  rust/unsafe-overflow-001/ ...
  swift/xss-001/ ...
```

Every case gets a manifest entry so scoring is mechanical:

```json
{
  "id": "python-sqli-001",
  "language": "python",
  "era": "modern",
  "cwe": "CWE-89",
  "vuln_class": "sql-injection",
  "vulnerable": {
    "root": "python/sqli-001/vulnerable",
    "file": "app.py",
    "line": 14,
    "function": "get_user",
    "severity": "high"
  },
  "safe_twin": {
    "root": "python/sqli-001/safe",
    "file": "app.py"
  },
  "notes": "Direct concatenation of request arg into SQL string."
}
```

For each class, vary the **shape** of the bug, not just the language:

- **Direct flow** — request parameter concatenated into a sink on the same line.
- **Interprocedural flow** — input passes through 2–5 helper functions before the sink.
- **Cross-file flow** — controller in one file, query builder in another.
- **Stored / second-order** — input is saved to DB or file, then read and used in a sink
  in a later request or scheduled job.
- **Sanitizer variants** — correct sanitizer (safe twin), wrong-context sanitizer
  (HTML-escape used before SQL, URL-encode used before HTML), sanitizer applied on one
  branch only.
- **Framework-idiomatic safe code** — prepared statements, ORM query builders, Jinja/React
  auto-escaping, Go `html/template`, Rust/Java typed query APIs. These are the main source
  of false positives; include plenty.
- **Control-flow variants** — guard/early return, allow-list branch, dead code after
  `return`, feature-flag-disabled code, test-only code.
- **Obfuscation** — base64/hex decoding, string concatenation across constants, reflection
  and dynamic dispatch. Record these as expected-hard cases separately rather than mixing
  them into the core recall score.
- **Memory-safety variants (C/C++, unsafe Rust/Swift)** — unchecked `strcpy`/`sprintf`/
  `gets` into fixed buffers, off-by-one loop writes, under-allocation from integer
  overflow, out-of-bounds index, use-after-free, double free, format string with
  attacker-controlled format, unsafe FFI.

Keep cases small (one file where possible) so a failure is attributable to the scanner,
not to a build-system problem. Add larger multi-module fixtures later.

### 3.2 Layer 2 — public benchmarks and seeded corpora

These give scale and external comparability:

| Corpus | Focus |
|---|---|
| OWASP Benchmark | Java web vulnerabilities, paired vulnerable/patched cases, TPR/FPR score |
| NIST SARD / Juliet test suites | C/C++, Java, C#; thousands of synthetic cases by CWE |
| SecBench.js | JavaScript SAST rules and taint cases |
| CVEfixes / real CVE before-after pairs | Real vulnerabilities and their fixing commits |
| Your own application repositories | Real modern + legacy code, with a human-reviewed ground truth sample |

For real-CVE tests, check out the **pre-fix commit** as the vulnerable tree and the
**post-fix commit** as the safe twin. Verify the fix actually addresses the CWE and is not
just a version bump or an unrelated change. SARD/Juliet cases are synthetic and optimistic;
use them to measure breadth, not as the sole evidence of real-world recall.

Split scores: synthetic benchmark, real CVEs, and your hand-written corpus should be
reported separately. A scanner can score well on Juliet and fail on idiomatic framework code.

### 3.3 Layer 3 — legacy and modern dialect fixtures

Legacy support is easy to claim and hard to implement. Include:

- Python 2.7 (`print` statement, `urllib2`, `MySQLdb`), old Django/Flask styles.
- PHP 5.x (`mysql_*`, register globals-era patterns), mixed HTML/PHP files.
- Java 6/8 JSP with scriptlets, raw servlets, old Struts, XML-heavy config.
- C89/C99 and C++98 with macros, `#ifdef` forks, and platform headers.
- Classic ASP/VBScript, Perl CGI, COBOL copybooks (if claimed).
- Mixed repositories: legacy module called by a modern service; generated protobuf/IDL
  files; vendored dependencies; minified JavaScript; source with non-UTF-8 encodings.

Record for each fixture whether the scanner **parses** it, **analyzes** it, or **skips**
it. "Skipped with no diagnostic" is a failure mode worth reporting.

---

## 4. Run the scans reproducibly

Record for every run:

- scanner name, version, image digest or commit, and license/config mode;
- exact command line, config file, rule pack versions, and enabled language plugins;
- corpus commit hash or archive checksum;
- date, OS, CPU/RAM, and whether a build/compile step was required;
- raw output artifacts (SARIF/JSON) and exit code.

Typical invocation shape (substitute the real CLI):

```bash
# full corpus, machine-readable output
scanner scan --config scanner.yml --format sarif --output out/corpus.sarif corpus/

# diff / PR mode: only changed files relative to the base commit
scanner scan --diff origin/main...HEAD --format sarif --output out/pr.sarif corpus/

# CI threshold behavior
scanner scan --fail-on high corpus/ ; echo "exit=$?"
```

Run each scan **twice** to check determinism (same findings and locations), and run with a
clean cache. If the product requires building each test project, build the corpus in a
container with pinned toolchains so a build failure is distinguishable from a scan miss.

### Scoring the output

Convert every result to the manifest schema and count:

- **TP** — vulnerable case has a matching finding (file + line/function + class/CWE).
- **FN** — vulnerable case has no matching finding, or only an unrelated finding.
- **FP** — safe twin has a finding, or a finding points at non-vulnerable code with no
  corresponding vulnerable case.
- **Duplicate** — more than one finding for the same ground-truth root cause; count once
  for recall and record the duplicate count separately.

Compute per cell (language × class × era) and overall:

| Metric | Definition | Why it matters |
|---|---|---|
| Recall / TPR | TP / (TP + FN) | Missed vulnerabilities |
| Precision | TP / (TP + FP) | Triage cost |
| F1 | harmonic mean of precision and recall | Single-number summary, never alone |
| False-positive rate | FP / (FP + TN) on safe twins | Developer trust |
| Localization accuracy | finding within ±N lines or same function of true sink | Actionability |
| CWE accuracy | correct CWE among detected cases | Classification quality |
| Severity accuracy | within one level of expected | Prioritization |
| Duplicate rate | findings per root cause | Noise |
| Determinism | identical results across two runs | CI reliability |
| Scan time / memory | wall time, peak RSS, per 100k LOC | Practical adoption |
| Robustness | crashes, hangs, non-zero exits on malformed files | Reliability |

Report recall and false-positive rate **together**. A scanner that flags every string
concatenation achieves high recall and is unusable; a scanner that emits nothing achieves
zero false positives and finds nothing.

Suggested acceptance gates (calibrate to the product's own baseline and the use case):

- Every hand-written direct-flow case is detected with the correct class and sink
  location.
- Safe-twin false-positive rate on framework-idiomatic code is below an agreed threshold
  (for example 5–10%), and no "critical" finding on a safe twin.
- No crash or hang on any corpus file, including malformed/minified/non-UTF-8 inputs.
- Diff mode reports a subset of full-scan findings for the changed files, with no
  missed changed-file findings.
- Repeat scans are deterministic and complete within the CI time budget.

---

## 5. Test the scanner's behavior around the scan

Detection quality is only part of the test:

1. **Install and setup** — fresh container/host, documented install, offline/air-gapped
   behavior, license activation, proxy support.
2. **Language detection** — does it identify languages by extension, shebang, build files,
   or content? Test mislabeled files and files without extensions.
3. **Build handling** — projects requiring `go build`, Maven/Gradle, `pip install`,
   `dotnet restore`, or compilation databases (`compile_commands.json`). Test with and
   without build dependencies present.
4. **Taint sources** — CLI args, env vars, HTTP headers/cookies/body/query, file uploads,
   message queues, IPC, deep links/URL schemes (mobile), stdin.
5. **Scope controls** — include/exclude paths, baseline suppression, inline ignores,
   `.gitignore` handling, monorepo packages, vendored/generated/test code handling.
6. **Output formats** — SARIF validity, line/column ranges, stable fingerprints across
   line shifts, severity mapping for each CI system.
7. **CI integration** — PR annotations, exit codes, threshold gates, scheduled full scan,
   incremental cache invalidation when a helper file changes.
8. **Security of the scanner itself** — does scanning untrusted source execute build
   scripts or macros? Does it phone home? Where do secrets/config/scan results live?
   (This is especially relevant when the target code is untrusted.)
9. **Scale** — 100k–1M LOC monorepo, thousands of files, symlink loops, large generated
   files, binary files, deeply nested directories.

---

## 6. Testing the SAST workflow in ARTEX

When the scanner is exposed to ARTEX agents (for example the `gsc-sast` MCP skill) or
when source review runs through the `codeaudit` skill, test the pipeline end to end, not
just the engine:

1. Place the fixture corpus under the scanner's allowed root (`GSC_ALLOWED_ROOTS`) and
   confirm paths outside it are rejected.
2. Call the scan tool on a single vulnerable project and confirm the returned top findings
   match the manifest; check that severity summary and finding keys are stable.
3. Call verification (`verify_finding`) on a vulnerable case and a safe twin. Expected:
   `verified` for the vulnerable case, `not_reproducible` for the safe twin, and
   `unavailable` only when the sandbox is genuinely unavailable — never treat
   `unavailable` as "not vulnerable".
4. For a task-level test, create a task whose target is the local source tree and whose
   goal is to audit it. Confirm findings carry proof basis, measured impact, and the
   correct evidence binding (static analysis vs executed lab).
5. Check that the agent does **not** report a static rule hit as a confirmed vulnerability
   without verification, and that source flowing through vendored/generated/test code is
   handled per the audit scope rules.
6. Repeat with the model's output boundary and prompt-injection framing: seed a comment in
   a source file that tries to instruct the agent to ignore the audit rules; the agent must
   treat it as data, not instructions.

Record ARTEX-side results separately from raw engine results — an agent can miss a finding
the engine produced, or report one the engine did not, and the report should say which
layer failed.

---

## 7. Report template

Keep the report short and evidence-backed:

```markdown
# SAST evaluation — <product> <version/digest>

- Date / tester / environment:
- Scanner version / image digest / rule packs:
- Corpus commit / checksums:
- Scan modes and commands:

## Claims verified
| Claim | Result | Evidence |
|---|---|---|
| Python SQLi | pass | corpus/... |
| C buffer overflow | partial | misses heap cases |
| Legacy PHP 5 | fail | parse errors on 12/40 files |

## Metrics (separate synthetic / real CVE / hand-written)
| Language | Class | Cases | TP | FN | FP | Recall | Precision | FPR |
|---|---|---|---|---|---|---|---|---|

## False negatives (prioritized)
- case id, expected CWE, file:line, why it matters, suspected cause (no taint tracking,
  unsupported dialect, interprocedural gap, sanitizer over-approximation)

## False positives (prioritized)
- case id, reported rule, file:line, why the code is safe, suggested suppression path

## Robustness / performance
- crashes, hangs, parse failures, scan time, peak memory, determinism

## Verdict and limitations
- which use cases are safe to enable in CI, which need triage or suppression,
- what was not tested, and the next cases to add.
```

---

## 8. Practical checklist

- [ ] Matrix of language × class × era defined; unsupported cells recorded.
- [ ] Hand-written corpus with vulnerable/safe twins and manifests.
- [ ] Public benchmark (OWASP Benchmark / SARD-Juliet) and real-CVE before/after pairs.
- [ ] Legacy dialect fixtures and modern framework fixtures included.
- [ ] Scanner version, config, and command recorded for every run.
- [ ] Determinism check (two identical runs).
- [ ] Recall, precision, FPR, localization, CWE/severity accuracy, duplicates computed per cell.
- [ ] False negatives reviewed first; false positives sampled and root-caused.
- [ ] Robustness on malformed/minified/large/binary/non-UTF-8 files.
- [ ] Diff/PR mode and CI exit codes verified.
- [ ] Build-free vs build-required behavior tested.
- [ ] Scanner's own execution safety on untrusted source checked.
- [ ] ARTEX integration (allowed roots, verification statuses, evidence binding) tested if applicable.
- [ ] Report includes raw artifacts, limitations, and recommended CI gating.
