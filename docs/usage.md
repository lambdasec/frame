# Using Frame: scanning, CI, configuration and every command

## Scanning

```bash
frame scan app.py                       # one file
frame scan src/                         # every supported language under src/
frame scan src/ -l java                 # one language (or -p "app/**/*.py" for a glob)
frame scan src/ -f sarif -o out.sarif --fail-on high    # SARIF, non-zero exit on high+
frame scan src/ --ai                    # add LLM detection and triage (see ai.md)
```

Text output lists the files with findings and a summary line; `-f json` and `-f sarif` carry the same findings plus stable paths and fingerprints. Exit status: 0 clean, 1 findings at or above `--fail-on`, 2 the scan could not run.

Every finding has a `category` (`taint`, `memory`, `crypto`, `secret`, `access-control`, `hardening`, `dependency`, `ai`) and an `evidence` level saying how strongly it is proven, weakest first: `matched` (a usage or pattern), `llm-detected`, `llm-verified`, `data-flow` (a source-to-sink path), `solver-verified` (the solver proved the path reachable), `exploit-confirmed` (a generated test triggered it in your own code), `runtime-confirmed` (a multi-step chain confirmed against the running app). In SARIF both are result properties. A finding in test code has `context: "test"` (`(test code)` in the text): the file imports a test framework, declares tests the way its framework finds them (`[Fact]`, a JUnit `@Test`, an asserting pytest `test_*` function) or registers callbacks with `describe` / `it` / `test`, whatever the file is called. It is a tag, not a filter; only a credential found by its variable's name drops to `low` there.

`frame inventory [dir]` reports what a repository contains without analysing it: languages, the frameworks Frame has packs for, dependency manifests and lockfiles, the language runtime a project pins (see below), infrastructure-as-code, Dockerfiles, LLM SDKs and MCP servers, and each MCP tool with what its handler can do (shell, code execution, files, network, database, deserialization) (`-f json` for every path).

`frame deps` covers dependencies: the graph from every lockfile and manifest, known vulnerabilities and whether your code reaches them, upgrade plans that it can apply and verify, licence policy, SBOM and VEX. `frame scan . --sca` adds vulnerable dependencies to the source scan, with attacker data reaching a vulnerable function reported at the call site. Both are covered step by step in [dependencies.md](dependencies.md).

Empty, binary, non-UTF-8 and minified files never abort a scan, and neither does a file that cannot be read.

## Guardrails for CI and coding agents

```bash
frame scan . --write-baseline .frame-baseline.json --fail-on none                       # accept today's state
frame scan . --changed origin/main --baseline .frame-baseline.json -f json -o new.json   # only what's new
frame verify new.json          # after a fix: fixed / present / suppressed / uncertain / unverifiable
```

`--changed` widens to the files that import what changed, since editing a helper can make an untouched caller vulnerable. Fingerprints contain no line numbers, so inserting code above a finding keeps its identity, and `verify` never mistakes silencing or moving a finding for fixing it.

## GitHub Actions

```yaml
# .github/workflows/frame.yml
name: frame
on: [push, pull_request]
permissions:
  contents: read
  security-events: write        # upload SARIF to code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lambdasec/frame-action@v1
        with:
          path: src
          fail-on: high
```

The [action](https://github.com/marketplace/actions/frame-security-scan) installs Frame, scans, uploads the SARIF report to code scanning and fails the job on findings at or above `fail-on`. SARIF carries CWE tags and `security-severity`, so GitHub ranks the alerts.

| Input | Default | |
|---|---|---|
| `path` | `.` | Directory or file to scan |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low`, `any` or `none` |
| `args` | | Extra `frame scan` flags |
| `sarif-file` | `frame.sarif` | Where the report is written (also an output, with `exit-code`) |
| `upload-sarif` | `true` | Set `false` when the repo has no code scanning |
| `python-version` | `3.12` | Python that runs Frame |

For pull requests, scan only what the change can affect and fail only on new findings:

```yaml
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0             # --changed diffs against the base branch
      - uses: lambdasec/frame-action@v1
        with:
          args: --changed origin/${{ github.base_ref }} --baseline .frame-baseline.json
```

Any other CI runs the same thing from the command line:

```bash
pip install "frame-security[scan]"
frame scan src/ -f sarif -o frame.sarif --fail-on high
```

## pre-commit

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/lambdasec/frame
    rev: v1.6.3
    hooks:
      - id: frame
        # args: [--baseline, .frame-baseline.json]
```

The hook scans the staged Python, JavaScript/TypeScript, Java, C# and C/C++ files, widened to the files that import them, and blocks the commit on findings at or above `high` (or `fail_on` from `.frame.toml`).

## Coding agents (MCP)

[frame-mcp](https://github.com/lambdasec/frame-mcp) gives Claude Code, Codex, Cursor, VS Code, Windsurf, Gemini CLI, Zed and any other MCP client the whole of Frame as tools, so the agent can scan what it just wrote, fix it and confirm the fix:

```bash
claude mcp add frame -- uvx frame-mcp          # Claude Code
```

```toml
# Codex: ~/.codex/config.toml
[mcp_servers.frame]
command = "uvx"
args = ["frame-mcp"]
```

```json
// Cursor: .cursor/mcp.json  (VS Code: .vscode/mcp.json, under "servers" with "type": "stdio")
{"mcpServers": {"frame": {"command": "uvx", "args": ["frame-mcp"]}}}
```

| Tool | What it does |
|---|---|
| `scan` | Scan a path, symbolic, with `ai`, or with the authorization hunt (`hunt_authz`), optionally only changed files or against a baseline |
| `write_baseline` | Accept the current findings |
| `verify` | Re-check earlier findings: fixed, present, suppressed, uncertain |
| `fix` | Patch findings and re-scan to confirm (needs a model) |
| `exploit` | Attack a live target you are authorized to test |
| `packs_list`, `packs_check` | List and validate framework packs |
| `solve` | Check a separation logic entailment |
| `engine_handlers`, `engine_handler_facts`, `engine_siblings`, `engine_trace`, `engine_callers`, `engine_callees`, `engine_guards`, `engine_check` | Ask the engine about the project ([`frame query`](#frame-query-dir-tool)): answered from a warm index, each with its evidence, resolution and limits |

A `security-review` prompt runs scan, verify and fix in one go. The model for the AI tools comes from the `FRAME_LLM_*` variables set for the server or the project's `[llm]` table ([ai.md](ai.md)). Without MCP, an agent gets the same check by running `frame scan . --files <edited files>` after each edit.

For agents that load skills, [`lambdasec/skills`](https://github.com/lambdasec/skills) has `frame-security-scan`: running a scan, reading and triaging the findings, fixing them and re-scanning to confirm, in the open SKILL.md format.

## Suppressions

Silence a reviewed finding inline, optionally by rule:

```python
cursor.execute(query)  # frame: ignore[CWE-89] query is a static string
```

A marker covers its own line or the comment-only line above it. `frame: ignore` alone silences every finding there; `frame: ignore[CWE-89, 79]` only those CWEs (or finding types such as `sql_injection`). Suppressed findings are counted (`summary.suppressed`) and kept in the JSON; `--no-suppress` reports everything.

## Configuration

Every setting lives in one file: `.frame.toml`, or the same keys under `[tool.frame]` in `pyproject.toml`. Each command uses the nearest one above its target (`--config PATH` names one, `--no-config` ignores it). When a setting can be given more than one way, the first of these wins:

```
command-line flag  >  environment variable  >  config file  >  built-in default
```

```toml
min_severity = "medium"
fail_on = "high"
disable = ["CWE-798", "weak_hash"]   # CWE ids or finding types
exclude = ["vendor", "third_party"]  # added to the default excludes
packs = ["security/acme.toml"]       # extra framework packs

[licenses]                           # frame deps --licenses (see dependencies.md)
deny = ["GPL-*", "AGPL-*"]
unknown = "report"
include_dev = false

[llm]                                # the model for --ai, fix, exploit and the hunt (ai.md)
model = "anthropic/claude-haiku-5.5"
api_key_env = "OPENROUTER_API_KEY"   # the variable holding the key; never the key itself
stream = true

[hunt]                               # frame scan --hunt-authz / --hunt
classes = ["authz", "limits"]
concurrency = 8
trajectory_dir = ".frame/traces"
```

Unknown keys and values of the wrong type are an error naming the file, so a typo never silently disables a setting. Flags win over the file (`--min-severity`, `--fail-on`, `--disable RULE`, `--pack PATH`, `--model`, `--root`). Directory scans skip `.git`, `node_modules`, `.venv`, `__pycache__` and similar, and `build`/`dist`/`out` when they hold generated output (a source map, `tsconfig.tsbuildinfo` or `CMakeCache.txt`); `--no-default-excludes` scans them. [`examples/configs/`](../examples/configs/README.md) has a minimal, an AI, a dependencies and a hunt config to start from.

The settings tables:

| Key | Default | |
|---|---|---|
| `llm.base_url`, `llm.model` | | the endpoint and model (`FRAME_LLM_BASE_URL`, `FRAME_LLM_MODEL` win) |
| `llm.api` | `auto` | the wire format: `openai` (chat completions: OpenRouter, OptiQ, vLLM, llama.cpp, MLX...), `anthropic` (the Messages API, with prompt caching), or `auto`, which picks `anthropic` for `api.anthropic.com` |
| `llm.api_key_env` | `FRAME_LLM_API_KEY` | the variable holding the key (set it to `""` to send none) |
| `llm.temperature` | 0.0 | sampling temperature |
| `llm.max_tokens` | 4096 | completion budget per call |
| `llm.timeout` | 60 | seconds per request (a hung connection, not a cap on the work) |
| `llm.total_timeout` | 0 (derived from the request timeout) | seconds for one HTTP call before its socket is closed |
| `llm.json_mode` | `json_schema` | `json_schema`, `json_object` or `off`, for servers without structured output |
| `llm.stream` | false | stream responses, so a slow generation does not trip a read timeout |
| `llm.stream_stall_timeout` | 60 | seconds with no new streamed token before the stream is re-issued |
| `llm.outage_wait` | 0 (off) | after the retries, keep retrying an unreachable endpoint (network errors, HTTP 408/425/429/5xx) every 30 s for up to this many seconds; for long unattended runs |
| `llm.cache_path` | | a JSON file that keeps LLM verdicts across runs |
| `llm.context_lines` | 12 | lines of code around a finding sent to the model |
| `llm.max_context_chars` | 6000 | cap on one code snippet |
| `llm.drop_threshold` | 0.75 | triage drops a finding only as a false positive at or above this confidence |
| `llm.triage_agentic` | false | let triage use tools to read more of the repository |
| `llm.max_tool_steps` | 30 | tool calls per agentic detect/triage session |
| `llm.agent_max_tokens` | 16000 | completion budget per agent turn |
| `llm.agent_context_budget_chars` | 400000 | context an agent session keeps before it is compacted. On the Messages API the endpoint compacts at a quarter of this in tokens (at least 50,000) and the history is never rewritten; elsewhere the oldest tool results are elided, then the oldest turns folded into a progress note, down to half of it, and only when that frees a tenth: a compaction rewrites history and so costs the prefix cache, so it is rare and large |
| `llm.context_window` | 0 | the model's context window in tokens; 0 asks the endpoint (`GET <base_url>/models`: `context_window`, `context_length`, `max_context` or `max_model_len` of the model). When it is known, an agent session is also compacted once its prompt passes 70% of the window less the reply's `agent_max_tokens`, measured from the last call's `prompt_tokens`, down to half of that; without it only the character budget applies. Not used on the Messages API, which compacts on the server |
| `llm.agent_retries` | 5 | retries for a failed agent turn (backoff 2, 4, 8, 16, 30 s; a 429 or 503 waits what its `Retry-After` header asks, up to 120 s) |
| `llm.exploit_max_steps` | 250 | `exploit` steps (`--max-steps` wins) |
| `llm.hunt_max_steps` | 200 | turns for the single-agent hunt, where Frame has no frontend for the language |
| `pentest.sessions_file` | empty (shell mode) | live exploit identity/login recipes JSON; `--sessions FILE` wins; config-relative paths resolve beside the config file, flag-relative paths from the working directory |
| `pentest.timeout` | 15 | positive seconds per structured HTTP/browser operation |
| `pentest.max_requests` | 100 | positive shared budget for all structured accounts, logins, identity checks, CSRF fetches, redirect hops and transfers |
| `pentest.max_body_bytes` | 1048576 | positive HTTP body limit, including HTTP identity checks; not a browser process memory limit |
| `pentest.max_output_chars` | 4000 | positive cap on each redacted response/DOM preview in characters |
| `hunt.concurrency` | 8 | unit agents at once |
| `hunt.unit_steps` | 24 | tool turns per unit |
| `hunt.max_units` | all | units audited (the rest are reported as deferred) |
| `hunt.scout_steps` | 30 | tool turns per scout; 0 turns the scouts off |
| `hunt.max_scouts` | 16 | scouts that explore the repository before the units |
| `hunt.coverage_readers` | 2 | code read by this many units and owned by none gets a unit of its own after the first wave; 0 turns this off |
| `hunt.trajectory_dir` | | write each agent run's trace (HF Session-Trace JSONL) here; an interrupted trace is resumed |
| `hunt.classes` | `["authz"]` | the flaw classes the hunt looks for: `authz`, `limits`, `race`, `workflow`, `replay`, `bruteforce`, `logic` (every business-logic class) or `all` ([ai.md](ai.md#hunting-business-logic-flaws---hunt)) |
| `kb.enabled` | true | false uses built-in packs only and no advisories (`FRAME_KB=off`) |
| `kb.source`, `kb.cache` | `hf:lambdasec/frame-kb`, `~/.cache/frame/kb` | where `kb pull` gets packs and where packs and advisories are cached |
| `sca.advisories_source` | the last advisories pull's source, else `hf:lambdasec/frame-advisories` | where advisories come from |
| `sca.registry_cache` | `~/.cache/frame/registry` | registry metadata for `--plan --registry` |
| `sca.backport_cache` | `~/.cache/frame/backport` | OSV records and fix commits for `--backport` (a recorded directory works air-gapped) |
| `engine.generated_line_threshold` | 2000 | a file with lines this long is treated as minified or generated |
| `engine.aggressive_detectors` | false | Java context-dependent detectors (field-initializer secrets); use only with LLM triage |

Every file Frame reads from a project:

| File | What it holds |
|---|---|
| `.frame.toml` / `[tool.frame]` in `pyproject.toml` | the settings above |
| `.frame/packs/*.toml` | the project's own framework packs ([coverage.md](coverage.md)) |
| `pentest.sessions_file` (JSON, path chosen in the Frame config or with `--sessions`) | named runtime identities/login/action recipes, with environment references for credentials; execution limits remain in `[pentest]` |
| `.frame/kb.lock` | the pinned knowledge-base revision (`frame kb pull --lock`) |
| `.frame/vex.toml` | recorded VEX decisions ([dependencies.md](dependencies.md#vex)) |
| `.frame-baseline.json` (any name) | accepted findings (`--baseline`, `--write-baseline`) |
| `# frame: ignore[...]` comments | inline suppressions |

## Knowledge base

Framework packs and vulnerability advisories arrive as data, between Frame releases, from two public datasets: [`lambdasec/frame-kb`](https://huggingface.co/datasets/lambdasec/frame-kb) (packs and spec tables) and [`lambdasec/frame-advisories`](https://huggingface.co/datasets/lambdasec/frame-advisories) (the OSV advisory database, rebuilt daily). `frame kb pull` downloads the packs for the languages a project uses, and `frame kb pull --advisories` the advisories for the ecosystems its dependencies use. Every file is checked against the manifest's SHA-256 and cached (`~/.cache/frame/kb`, or `FRAME_KB_CACHE`); scans read the cache and never go to the network (with no packs cached they use the ones built into Frame).

```bash
frame kb pull --lock              # this project's languages; pin the revision in .frame/kb.lock
frame kb pull --advisories        # vulnerability advisories (lambdasec/frame-advisories, rebuilt daily)
frame kb status                   # which revisions a scan here would use
FRAME_KB=off frame scan .         # built-in packs only, no advisories
```

For air-gapped CI, lay out a revision on a connected machine and pull from the directory (or an internal HTTPS mirror):

```bash
frame kb build packs/ kb-2026.10/ --revision 2026.10    # packs, on the connected side
frame kb pull --source /mnt/kb-2026.10 --lock           # in CI
frame kb pull --advisories --source /mnt/advisories     # advisories: a copy of a pulled revision directory
```

`--source` (or `FRAME_KB_SOURCE` for packs, `FRAME_ADVISORIES_SOURCE` for advisories) takes `hf:org/dataset`, an `https://` mirror, or a directory. The source of the last advisories pull is remembered, so later scans read that cache. A knowledge base holds data files only (TOML and JSON); nothing in it runs.

## Command reference

Exit status, for every command that checks something: 0 clean, 1 findings (or violations) at or above the threshold, 2 the command could not run or could not judge.

### `frame scan [target]`

| Flag | |
|---|---|
| `-f`, `--format text\|json\|sarif\|markdown\|gitlab\|sonar` | output format (markdown: a PR-comment / `$GITHUB_STEP_SUMMARY` report; gitlab: GitLab SAST report; sonar: SonarQube generic issue import) |
| `-o`, `--output FILE` | write to a file instead of stdout |
| `-l`, `--language LANG` | which files a directory scan walks (default: every supported one), and the language of files with an unknown extension |
| `-p`, `--pattern GLOB` | only files matching the glob |
| `--fail-on critical\|high\|medium\|low\|any\|none` | exit 1 at or above this severity (default: config, else high) |
| `--fail-on-evidence LEVEL` | only fail (per `--fail-on`) on findings at or above this evidence level (`matched`, `llm-detected`, `llm-verified`, `data-flow`, `solver-verified`, `exploit-confirmed`, `runtime-confirmed`); ANDed with `--fail-on`, so `--fail-on-evidence solver-verified` breaks the build only on findings Frame proved |
| `--min-severity critical\|high\|medium\|low\|info` | report only at or above this (default: config, else low) |
| `--disable RULE` | drop a CWE id or finding type (repeatable) |
| `--config FILE` / `--no-config` | use this config file / ignore config files |
| `--no-suppress` | ignore `frame: ignore` comments |
| `--no-default-excludes` | also scan `.git`, `node_modules`, `.venv` and similar |
| `--changed [REF]` | only files that differ from REF (default HEAD), widened to the files that import them |
| `--files PATH...` | only these files (combines with `--changed`) |
| `--baseline FILE` / `--write-baseline FILE` | report only findings not in the baseline / record this run's findings |
| `--root DIR` | the root that finding paths and fingerprints are relative to |
| `--no-cross-file` | analyse each file alone |
| `--cross-file-limit N` | most files of one language family (Python; JavaScript and TypeScript; Java and C#) one cross-file analysis spans (default 2000); a family over it is analysed in groups of files that import one another, each within the limit, with a warning (imports between groups do not resolve) |
| `--pack PATH` / `--no-packs` | load an extra pack (repeatable) / skip the built-in packs |
| `--verify-secrets` | ask each found credential's provider whether it still works ([secrets.md](secrets.md#verifying-with-the-provider); network, off by default) |
| `--confirm-proofs` | compile and run each directly constructible C integer-overflow or out-of-bounds finding under AddressSanitizer+UndefinedBehaviorSanitizer; an observed fault raises it to the `exploit-confirmed` evidence level (runs compiled code, opt-in, offline, no model; [ai.md](ai.md#proof-carrying-findings---confirm-proofs)) |
| `--proof-tests-dir DIR` | with `--confirm-proofs`: write each confirmed finding's reproduction test (a self-contained C file) to DIR as a regression guard |
| `--reproduce-proofs` | implies `--confirm-proofs`; drive a seeded agent to write a program that makes a suspected C memory finding fault under the sanitizers (a solver finding whose value is read from stdin/argv, and any structural or LLM-detected C finding whose CWE a sanitizer can observe), the sanitizer the sole oracle, raising a reproduced finding to `exploit-confirmed` where triage cannot drop it (uses the `[llm]` endpoint, runs a model, opt-in; [ai.md](ai.md#proof-carrying-findings---confirm-proofs)) |
| `--sca` | add vulnerable dependencies ([dependencies.md](dependencies.md)) |
| `--iac` | add infrastructure findings: Kubernetes manifests, Dockerfiles, Terraform, CloudFormation (directory targets; [iac.md](iac.md)) |
| `--vex openvex\|cyclonedx`, `--vex-out FILE` | with `--sca`: also write a VEX document |
| `--no-verify` | skip solver verification (faster, more false positives) |
| `--timeout MS` | solver timeout per check (default 5000) |
| `-v`, `--verbose` | more detail |
| `--ai` | LLM detection and triage ([ai.md](ai.md)) |
| `--llm-detect` / `--llm-triage` | only one of the two |
| `--model MODEL` | the model for this run (wins over `FRAME_LLM_MODEL` and `llm.model`) |
| `--repo-scale` | one LLM session for the whole repository (with `--ai` or `--llm-detect`) |
| `--hunt-authz` | agentic hunt for authorization and business-logic flaws, with a verdict on every handler (a finding, safe, or unresolved); adds a `hunt` section to the output ([ai.md](ai.md#hunting-authorization-flaws---hunt-authz)) |
| `--hunt CLASSES` | the hunt for the named flaw classes, comma-separated: `authz`, `limits`, `race`, `workflow`, `replay`, `bruteforce`, `logic` or `all` (default: `hunt.classes`); with `--hunt-authz`, authorization is added ([ai.md](ai.md#hunting-business-logic-flaws---hunt)) |
| `--save-invariants PATH` | after a business-logic hunt, write the invariant behind each engine-backed finding as an `[[invariant]]` pack (entries already in the file are kept); put it in `.frame/packs/` and every scan checks it with no model ([ai.md](ai.md#invariants-as-data---save-invariants)) |

### `frame verify <findings.json>`

Re-scans the files behind earlier findings: `fixed`, `file_removed`, `present`, `suppressed`, `uncertain` or `unverifiable`. Exit 0 only when every finding is fixed or its file removed.

| Flag | |
|---|---|
| `--id FINGERPRINT` | only this finding (repeatable) |
| `-f`, `--format text\|json` | output format |
| `--timeout MS` | solver timeout |

### `frame deps [dir]`

The dependency graph, vulnerabilities, upgrades, licences, SBOM and VEX; a walkthrough is in [dependencies.md](dependencies.md).

| Flag | |
|---|---|
| `-f`, `--format text\|json` | output format |
| `-o`, `--output FILE` | write to a file instead of stdout |
| `--exclude DIR` | skip a directory name or relative path (repeatable) |
| `--resolve` | run Maven, Gradle and pip to resolve projects without a lockfile (runs the build configuration) |
| `--image REF` | also read a container image's OS packages, the PyPI, npm and Maven packages installed in it, and the modules compiled into its Go and Rust binaries (a reference Docker has or can pull, or a `docker save` `.tar`; repeatable) |
| `--rootfs DIR` | the same for an unpacked root filesystem (repeatable) |

A source scan also reads the language runtime the project pins in its own files, with no `--image`/`--rootfs`, and matches it against the same runtime advisories: Node.js from `.nvmrc`, `.node-version`, the `nodejs` line of `.tool-versions`, `package.json` `engines.node`, and a `FROM node:<tag>` in a Dockerfile. Only an exact `MAJOR.MINOR.PATCH` version is matched; a range (`>=20`, a bare-major tag `node:22`, `lts/*`) names no single release and is skipped, never guessed. `frame inventory` lists the same pins.

| `--vulns` | match against the cached advisories |
| `--no-reachability` | with `--vulns`: do not read the source for imports and calls |
| `--backport` | with `--vulns`: apply each npm advisory's upstream fix commit to the installed version as a `patch-package` patch (shown as a diff; `--apply` writes it and the `postinstall`); fetches the OSV record and the commits ([dependencies.md](dependencies.md#backported-fixes)) |
| `--govulncheck FILE` | with `--vulns`: a `govulncheck -json ./...` report (source mode) whose call-graph reachability replaces Frame's for the Go advisories it decided (repeatable; [dependencies.md](dependencies.md#is-it-reachable)) |
| `--fail-on critical\|high\|medium\|low\|any\|none` | with `--vulns`: exit 1 at or above this severity; exit 2 if advisories are missing or one at or above it could not be decided (an untagged submodule commit; default none) |
| `--plan` | with `--vulns`: the smallest safe upgrades and the edits, as a diff |
| `--registry` | with `--licenses` / `--sbom`: fill unknown licences from the registries (npm, PyPI, RubyGems, crates.io, NuGet, Maven Central); with `--vulns`: also list the project's declared ranges that admit vulnerable releases; with `--plan`: fetch release metadata (npm, PyPI, crates.io, NuGet) and solve the upgrades of all packages together with Z3, so upgrading a package in between replaces an override, and for Go read each fix's `go` directive from the module proxy to name fixes that need a newer Go (network; cached) |
| `--mitigate` | with `--vulns`: write each complete configuration mitigation not yet applied (a properties file, else the Dockerfile), as a diff until `--apply` |
| `--apply` | write what `--plan` and/or `--mitigate` propose, then re-read and report what is fixed and what remains |
| `--relock` | with `--apply`: regenerate lockfiles with the package manager (runs it) |
| `--verify COMMAND` | with `--apply`: run your build or tests before and after; roll back an upgrade that breaks them |
| `--adapt` | with `--verify`: when the upgrade breaks the command, let a model adapt the code that uses the upgraded packages; kept only if the command passes and a re-scan finds nothing new (needs a model, [ai.md](ai.md#setting-it-up)) |
| `--licenses` | check licences against `[licenses]` (exit 1 on a violation) |
| `--sbom cyclonedx\|spdx` | print a CycloneDX 1.6 or SPDX 2.3 SBOM |
| `--vex openvex\|cyclonedx` | print VEX statements (implies `--vulns`; exit 1 on a conflict with `.frame/vex.toml`) |
| `--product ID` | with `--sbom`/`--vex`: the product identifier (default `pkg:generic/<directory>`) |
| `--dev-not-shipped` | with `--vex`: state dev-only dependencies `not_affected` |

### `frame fix <source>`

Patches findings and re-scans to confirm each patch (needs a model, [ai.md](ai.md)).

| Flag | |
|---|---|
| `--guidance FILE` | findings JSON to fix (`-` for stdin), from `frame scan -f json` |
| `--deps` | mitigate vulnerable dependencies in code, the version unchanged ([dependencies.md](dependencies.md#fixing-in-code-when-you-cannot-upgrade)) |
| `--include-called` | with `--deps`: also call sites with no attacker data flow |
| `--diff` / `--in-place` | print a diff (the default) / write the patches |
| `--no-verify` | do not re-scan the patched code |
| `--model MODEL` | the model for this run (wins over `FRAME_LLM_MODEL` and `llm.model`) |
| `--format text\|json` | output format |

### `frame exploit --target URL`

Drives an agent against a live target you are authorized to test ([ai.md](ai.md)): `--goal`, `--guidance FILE`, `--success-check COMMAND`, `--max-steps N` (default `llm.exploit_max_steps`, 250), `--exec-timeout S` (default 120), `--model`, `--format text|json`, `--trace-out FILE`.

`--sessions FILE` selects the structured [session tools](#structured-session-tools)
instead of the shell tool. It defaults to `pentest.sessions_file` in the Frame config
and cannot be combined with `--deps`. The model still needs its configured endpoint;
session tools do not themselves use a model. `--success-check` is the operator's
external oracle, run locally as before. Without an oracle a run remains unsolved,
even when the model narrates success or a request returns 200. Session setup failure
exits 2; observed success exits 0; unsolved exits 1.

`frame exploit --dynamic` confirms a multi-step web chain against the live `--target`. A model-in-the-loop agent sends one HTTP request at a time, reads each response, and re-plans, so it discovers the deployment's real paths, parameter names and response fields at run time and composes a chain (register, leak a token through an injectable read, reset, escalate, read the secret) that a fixed script cannot. Success is external, never the model's claim: pass `--success-check COMMAND` (exit 0 means solved) or `--success-contains STRING` (the marker appears in the latest response body), and at least one is required. On confirmation the request sequence is recorded as an `exploit_chain` finding at the `runtime-confirmed` evidence level (the only rung an external oracle, not Frame, decides), written to `--out-dir DIR` as `dynamic-exploit.json` (the ordered chain, Authorization headers and credential-shaped fields redacted); when a single `--guidance` finding was supplied, that finding is re-emitted with its evidence raised. Reuses `--goal`, `--max-steps N`, `--exec-timeout S`, `--model`, `--format text|json` and `--trace-out FILE`. Authorized testing only; the target host is the operator's responsibility, as with `--target` ([ai.md](ai.md#dynamic-chain-exploitation-frame-exploit---dynamic)).

`frame exploit --deps` needs no live target: it turns reachability into runnable tests. Give it a `frame scan --sca -f json` findings file (`--guidance FILE`) and the project (`--root DIR`); for each reachable finding (attacker data reaching a vulnerable dependency call or a code injection sink: SQLi, command injection, XSS, path traversal, SSRF), a seeded agent drives the project to that call and a harness spy confirms the marker reaches it through the project. The runner follows the language of the call site's file: Python, JavaScript/TypeScript, Java (needs a JDK) or C# (needs the .NET SDK); a C/C++ finding is skipped (`frame scan --confirm-proofs` covers those). `--out-dir DIR` writes each confirmed Python reproduction as a pytest and any other as its confirmed driver (`repro_<id>.js`, `.ts`, `.java`, `.cs`). `--check-fixed DIR` re-runs the confirmed driver against a fixed copy of the project and verifies the reproduction no longer reaches the sink (the fix-loop: a proof of the vulnerability becomes a proof of the fix) ([ai.md](ai.md#proof-carrying-findings---confirm-proofs)).

### HTTP session API

`frame.pentest` supplies an HTTP foundation for runtime testing, independent of a
model. `HttpSession` holds one identity's cookies and optional headers in memory:

```python
from frame.pentest import HttpSession, IdentityCheck

alice = HttpSession("alice", "http://localhost:8080",
                    identity=IdentityCheck("/me", {"user": "alice"}))
alice.login("/login", form={"user": "alice", "password": "test-password"})
response = alice.request("GET", "/objects/123")
```

`login` accepts `form=` or `json_body=` and optional `headers=`. It clears old
cookies, submits credentials without following redirects, then verifies the
configured identity with a GET. `IdentityCheck(path, expected, status=200)` requires
nonempty top-level JSON fields with matching values and types. A login page or
redirect is not proof of authentication. Choose a read-only identity endpoint.
Use separate `HttpSession` instances for separate accounts and workers.

Every `request` checks the configured identity first; mismatch or expiry raises
`SessionExpired` before the requested action. Requests without an identity check
must explicitly use `authenticated=False` (anonymous access or login setup).
`verify()` checks identity explicitly. Bearer/API tokens can be supplied in
constructor `headers=`; token extraction and refresh are caller-managed.
`clear()` discards cookies and headers. Nothing is persisted automatically.
`Response` exposes `status`, `url`, `headers`, `body` and `json()`; HTTP 401/403 are
returned as observations rather than transport errors. Transport failures raise.

Requests and followed redirects stay on the base URL's exact origin (scheme, host,
effective port); otherwise `ScopeError` is raised before sending. Environment
proxies are disabled. This confines this HTTP client only: it is not a shell or
network sandbox. Constructor limits are `timeout=15` seconds per socket operation,
`max_requests=100` (includes login, identity preflights and redirects), and
`max_body_bytes=1048576`; exhausted limits raise rather than returning truncated
evidence. `follow_redirects=False` returns redirects without following them.
Response bodies and headers can contain secrets; retain them only deliberately.
Optional `budget=RequestBudget(limit)` shares a counter across HTTP sessions;
without it each has its own counter. `BudgetExceeded` is a `RuntimeError`, and
`requests_sent` reads the selected budget's used count. Budgets are sequential.

`CsrfToken(path, source, name, field=... | header=...)` configures a fresh GET before
each write (methods other than GET/HEAD/OPTIONS). `source` is `input` (HTML input's
name/value), `meta` (HTML meta's name/content), or `json` (a top-level string field).
HTML is read as UTF-8. Exactly one destination is required. Missing, ambiguous or
invalid tokens and non-200 token responses raise `CsrfError` before the write.
Pass `csrf=` to the constructor, an individual `request`, or `login` (which fetches
the bootstrap token after clearing old cookies). The token fetch shares the cookie
jar and request budget. A field is inserted into the form or JSON object; a header
replaces any case variant of that header. Callers' supplied stale values are
replaced. Token fetches use the same per-request header overrides as the write.
`refresh_csrf(spec, headers=None)` explicitly fetches a token. Failed writes are never
automatically retried: an apparent CSRF failure could follow a real state change.

`import_browser_cookies(cookies)` atomically replaces cookies from an in-memory
Playwright-format snapshot, preserving path, expiry, Secure and HttpOnly. Cookies
must apply to the session host; their domain scope is narrowed to that host.
Partitioned cookies are rejected. HTTP clients do not enforce browser SameSite
rules, so an HTTP reproduction alone does not prove a browser CSRF attack.

The [runnable example](../examples/pentest_sessions/README.md) needs only local
HTTP. The API does not change `frame exploit`'s existing shell executor.

### Authorization comparison API

`check_access(AccessCase(name, owner, path, private_fields, allowed, denied), sessions)`
compares a GET resource across a mapping of named `HttpSession` identities. The
owner requires a configured identity check. Use a separate session for each
identity and point all sessions at the same application origin. The
owner is checked first. If that check fails, the remaining identities are skipped.
The owner must receive HTTP 200 and the exact private JSON fields before a denied
identity's HTTP 200 with those fields is `confirmed`. HTTP 401/403/404 without
those fields count as a correct denial; a status without the expected object,
failed identity check, network error or missing owner evidence is `inconclusive`.
Once owner evidence exists, a confirmed violation remains confirmed even if
another identity is inconclusive. Each observation retains its own verdict.
The result carries each identity's status and verdict. This first API handles
read access and explicit JSON evidence. Named identities can represent tenants
and administrators when the caller supplies their expected access. See the
[local access example](../examples/pentest_sessions/README.md).

`check_write(WriteCase(name, owner, actor, write_path, read_path, method, body,
before, after, expected), sessions)` checks one configured JSON write. It reads
the owner-visible object before the attempt and requires the supplied `before`
fields, then reads it again and compares both states. `expected` is `allowed` or
`denied`. A denied actor producing the `after` state is `confirmed`, while a
401, 403, or 404 with unchanged state is `protected`. Other outcomes, including
an unreadable state or identity failure, are `inconclusive`. The caller must
prepare and clean up the object, and should use a distinct fixture for each case.
This operation sends a real write and can change application state.
The owner must have a configured identity check. Both sessions must use the
same application origin, and distinct identities must use separate sessions.

`link_case(index, handler=..., file=..., case=...)` associates a configured
read or write case with one exact handler in the authorization hunt's engine
index. It records the handler's source location, protection and resource-access
facts with the case. A missing or ambiguous handler raises `ValueError`. Linking
does not send requests or derive account permissions or object identifiers.

This check compares live HTTP responses against a policy supplied by the caller.
It does not analyze source code or invoke Z3. A `confirmed` result means the
specified private object was observed across an identity boundary; the access
policy remains explicit until integration with Frame's authorization hunt.

### Browser session API

Browser login is optional: `pip install -e ".[pentest]"` in a source checkout, or
`pip install 'frame-security[pentest]'`, then `python -m playwright install chromium`.
The scanner's `scan` extra does not require Playwright. The
[browser example](../examples/pentest_sessions/README.md#browser-login-mfa-and-csrf)
runs a real Chromium login and TOTP challenge against a local fixture, without a
model or external target.

```python
from frame.pentest import BrowserSession, BrowserStep, IdentityCheck

with BrowserSession("alice", "http://localhost:8080",
                    identity=IdentityCheck("/me", {"user": "alice"})) as browser:
    http = browser.login("/login", [
        BrowserStep("fill", "#user", "alice"),
        BrowserStep("fill", "#password", "test-password"),
        BrowserStep("click", "#submit"),
        BrowserStep("follow_redirect"),
    ])
    response = http.request("GET", "/objects/123")
```

`BrowserSession` uses a disposable Chromium context for each login attempt. Its
constructor requires `identity=` and accepts `timeout=15` seconds per action or
request, `max_requests=100` routed browser HTTP requests, and optional
`executable_path=` for an installed Chromium. `browser_version` reports the actual
Chromium version while open; `requests_sent` counts routed HTTP attempts. Use it as a context manager or call
`close()` after use. Failed login discards the browser context.
`BrowserStep(action, target="", value="")` supports:

- `goto`: navigate to a path on the configured origin.
- `fill`: fill the selector in `target` with `value`.
- `click`: click a selector.
- `wait_for`: wait for a selector to become visible.
- `totp`: fill a selector with the current six-digit SHA-1 TOTP from the base32 seed
  in `value`. The standalone `totp(secret, at=None, digits=6, period=30)` also supports
  eight-digit codes and explicit times; SHA-256/SHA-512 and email/SMS MFA are not supported.
- `follow_redirect`: follow one pending navigation redirect with a fresh GET.

Login steps must match the application's actual flow, including intermediate MFA
pages and redirects. Every routed HTTP request is checked against the exact origin.
Each is fetched with automatic redirects disabled; navigation redirects are
consumed and require a configured `follow_redirect` step. Subresource/XHR redirects
and POST-preserving 307/308 redirects are rejected because they require additional
request replay. Login to an outside SSO origin is unsupported. Service workers,
WebSockets and downloads are disabled. These are browser HTTP controls, not an OS
network sandbox: run untrusted applications in an isolated worker. The wrapper does
not expose arbitrary JavaScript or a raw Playwright request client.

`login(path, steps)` returns a cookie-backed `HttpSession` only after its identity
check succeeds. `to_http(csrf=None)` makes another verified cookie snapshot;
localStorage/sessionStorage/IndexedDB bearer tokens are not transferred. By default
each HTTP snapshot has its own request budget and cookie jar. Passing
`budget=RequestBudget(...)` to `BrowserSession` shares it with transfers and
preflights; structured agent mode does this for every account. Cookie updates are not synced
back to the browser, and server-side expiry/rotation can invalidate a snapshot.
`act(steps)` checks identity before and after a configured browser action sequence;
`text(selector)` reads DOM text after an identity check. Individual browser controls
and HTTP snapshots are sequential; use separate sessions for concurrent workers.

The wrapper saves no profiles, screenshots or traces; Chromium may create temporary
runtime files. Step values are excluded from repr, and action errors are sanitized
because Playwright call logs may contain passwords. Cookies and TOTP seeds are still
sensitive in-memory data.

### Structured session tools

`frame exploit --target URL --sessions sessions.json --format json` exposes only:

| Tool | Arguments | Behavior |
|---|---|---|
| `session_list` | none | account names/kinds and named browser actions/observations, without recipes |
| `session_login` | `session` | host-configured login or token identity check |
| `session_verify` | `session` | explicit identity check |
| `session_request` | `session`, `method`, `path`, optional `form` or `json_body` | scoped HTTP with identity preflight, except explicitly anonymous accounts |
| `session_browser_action` | `session`, `action` | configured browser action checked before/after; refreshes the HTTP cookie snapshot |
| `session_browser_text` | `session`, `observation` | configured DOM selector, read after verifying identity |

There is no `run`, repository reader, arbitrary JavaScript, environment reader,
header override or option to disable identity checks. This does not sandbox the
application host or the operator's external success-check command. Every runtime
account targets the one `--target` origin. Limits belong to `[pentest]` in the
Frame config, not to the recipes file.

The strict JSON recipe has one top-level `sessions` object keyed by short account
names. Unknown/duplicate keys and missing environment values fail before the agent
runs. Each recipe has `kind: "http"`, `"browser"` or `"anonymous"`. An anonymous
recipe contains only `kind`. Other recipes require
`identity: {"path": "/me", "expected": {"user": "alice"}}`, optionally `status`.
Identity expectations and account/action names are public context.

HTTP recipes optionally contain `headers` and
`login: {"path": "/login", "form": {"user": "alice", "password": {"env": "APP_TEST_PASSWORD"}}}`.
Use `json_body` instead of `form` for JSON login; configured login maps accept
string literals or `{"env": "VARIABLE_NAME"}` values. Token headers need no login
recipe. `csrf` accepts the `CsrfToken` fields; HTTP login can have its own bootstrap
`csrf` recipe. Secrets belong in environment references, not project-file literals.
The recipes are not sent to the model.

Browser recipes require `login: {"path": "/login", "steps": [...]}` with the
`BrowserStep` fields `action`, `target`, `value`; values can reference environment
variables for passwords/TOTP seeds. `actions` maps names to step lists;
`observations` maps names to selectors. Browser recipes transfer cookies only and
do not accept headers. See the [HTTP recipe](../examples/pentest_sessions/sessions.json),
[browser recipe](../examples/pentest_sessions/browser-sessions.json) and
[offline agent example](../examples/pentest_sessions/README.md#structured-agent-tools).

JSON output includes `mode: "sessions"`, `requests_used` and `evidence`. Each
observation has an ID, tool/account, outcome and request count. HTTP probes also
record method, a path with query values removed, status, body SHA-256/length,
a redacted preview and a truncation flag. HTTP 401/403 are observations; expiry,
scope/budget violations and CSRF failures are errors, never confirmed findings.
These are observations, not replayable tests or automatic vulnerability verdicts.
`--trace-out` preserves the redacted observations and conversation. Known configured
credential/cookie values and sensitive JSON fields are masked; HTML previews omit
attributes and scripts. Redaction cannot guarantee removal of arbitrary encodings
or unrecognized target secrets. Previews can still contain sensitive application
data and are sent to the selected model during a live run.

The Python API is `SessionTools.from_file(path, target, **limits)` as a context
manager and `exploit_agentic(..., session_tools=runtime, client=client,
is_solved=oracle)`; supply exactly one of `session_tools` and `exec_tool`. Import
`SessionTools` from `frame.pentest.agent_tools`. Browsers start lazily and close on
exit. `runtime.evidence`, `runtime.budget` and `ExploitResult.evidence` expose the
observations/counter. The offline example uses scripted turns, so it measures
integration, not a model's vulnerability-discovery ability.

### Runtime pentesting API

Beyond sessions, `frame.pentest` is a Python API for the runtime-testing phases.
Every call is deterministic and offline; none sends a request on its own beyond the
HTTP(S) requests the sessions you pass make, and none starts a model. The runnable
walkthrough is [`runtime_demo.py`](../examples/pentest_sessions/README.md#runtime-phases-walkthrough).

- **Case nomination** (`nominate_cases(index)`): ranks the handlers worth a runtime
  authorization case from engine facts only (an unprotected resource-reaching entry
  point, an authorization-soundness lead, or a protected handler to test for IDOR),
  returning `CaseLead`s that state the fixture evidence the operator must still
  supply. The engine never invents a URL path or a private value. `CasePlan` pairs a
  lead with the `AccessCase` / `WriteCase` that completes it.
- **Application adapter** (`AuthorizationHarness`, `Account`): authenticates a set
  of accounts once (a failed login is never a silent skip) under one shared request
  budget, then runs completed cases with `check_access` / `check_write`. The VAmPI
  and crAPI suites are account-and-case configurations of this adapter and need a
  live target, so they run only when invoked.
- **Exploit verification** (`run_replay`, `ReplayTest`, `Oracle`): drives a request
  through an identity and applies an observable oracle (private object fields, a
  reflected marker, a redirect off origin, a status differential), with the request
  and response kept as redacted `Evidence`. A confirmed check serialises to a JSON
  replay that reruns deterministically. `retest_fix` calls a fix `fixed` only when
  the replay still executes and the signal is gone; a blocked replay is `unverified`.
- **Attack-surface inventory** (`build_inventory`, `openapi_operations`): unions the
  operations an application declares (its OpenAPI documents, via the engine's reader)
  with the operations seen in recorded traffic, matches each observed request to a
  templated operation and each operation to its source handler, and reports
  discovered / reached / tested / blocked per operation and identity. Unmatched
  traffic is listed, never dropped.
- **Managed execution** (`ManagedRun`, `NetworkBoundary`, `Budgets`): enforces an
  origin allowlist, a shared request budget, bounded concurrency and a wall-clock
  deadline in code, and records a version manifest. It is not an OS or network
  sandbox; running an untrusted target still needs a real worker boundary.
- **Out-of-band verification** (`CallbackCollector`): a self-hostable HTTP callback
  listener that mints unique attempt ids, records callbacks carrying a token, and
  correlates delayed events with `wait_for`. A DNS listener feeds the same collector
  through `record("dns", ...)`.
- **Stateful workflows** (`WorkflowTest`, `Step`, `Burst`, `Invariant`): own fixture
  setup and cleanup (cleanup always runs), drive an action sequence, optionally fire
  one action as a bounded concurrency burst, and check observable business-state
  invariants on the read-back value.
- **Resumable campaigns** (`Campaign`, `Hypothesis`, `Operation`): a durable JSON
  record of hypotheses, idempotent operations, redacted evidence, and coverage/cost.
  Credentials are never persisted; registered secrets are redacted. `load` recovers
  an interrupted run and `completed` skips finished operations;
  `retest_for_changes(files)` reopens the hypotheses whose handler is in a changed file.

### `frame iac [target]`

Infrastructure files (Kubernetes manifests, Dockerfiles, Terraform, CloudFormation) under a directory, or one file, against the policy packs ([iac.md](iac.md)). Findings at or above `--fail-on` exit 1. A violation that depends on values the files do not give is listed as undecided, never as a finding.

| Flag | |
|---|---|
| `-f`, `--format text\|json\|sarif` | output format |
| `-o`, `--output FILE` | write to a file instead of stdout |
| `--pack PATH` / `--no-packs` | load an extra policy pack (repeatable) / skip the built-in packs |
| `--min-severity critical\|high\|medium\|low\|info` | report only at or above this (default: config, else low) |
| `--fail-on critical\|high\|medium\|low\|any\|none` | exit 1 at or above this severity (default: config, else high) |
| `--render-helm` | render each Helm chart with `helm template` (default values, nothing fetched) and check the output; runs Helm |
| `--no-config` | ignore `.frame.toml` / `[tool.frame]` |

### `frame history [repo]`

Provider credentials anywhere in the git history: every line each commit added (all refs; `--range REV` for one branch or range, e.g. `origin/main..HEAD`), each credential reported once at the commit that first added it, with whether the current tree still has it. Values are never printed (the first four characters, the length, and a SHA-256 fingerprint in `-f json`). Comments count, unlike in `frame scan`: a real key in a comment is as leaked as one in a string. Exit 1 when any is found, 2 when the directory is not a git repository. `-f text|json`. `--verify` asks each credential's provider whether it still works ([secrets.md](secrets.md#verifying-with-the-provider)).

### `frame diff OLD.json NEW.json`

Pairs two `frame scan -f json` runs by fingerprint (exact, then loose by nearest line) and reports which findings a change introduced, fixed, or left unchanged, so a reviewer sees "this PR introduces 2, fixes 1" rather than diffing a baseline file by hand. Exit 1 when any finding was introduced, else 0. `-f text|json`.

### `frame query [dir] TOOL`

Asks the engine about a project: the facts the authorization hunt's agents use, for any agent or script. The project is scanned symbolically once (no model) and every file's translated program is kept; each tool answers over it. Tools: `handlers` (every entry point with whether it is protected, whether it reaches a resource, its sink kinds), `handler_facts`, `siblings` (the handlers of the same class or file, with the guards at their data accesses), `trace` (the engine's data flows in a function, each with its evidence level), `callers`, `callees`, `guards` (the conditions that hold on every feasible path to a line) and `check` (a claim decided over the feasible paths: `guarded_by` a pattern, `scoped_by_identity`, `lower_bound` / `upper_bound` with `--var` and `--bound`, `atomic_write` at a write of stored data, or `attempt_limit` at a function that compares a guess with a stored secret; `proved`, `refuted` with a witness, or `unknown`). A bound is decided by Z3 over the path conditions at the line, for a value the caller chooses (a request read, copied, converted to a number with a call in [`numbers.toml`](../frame/sil/specs/data/numbers.toml), or a handler parameter of a number type); `refuted` names the value that gets through, `NaN` included when a guard is written as a rejection (`if (v < 1) reject`), which NaN passes like every failed comparison. A computed or stored value is `unknown`. Arguments: `--name`, `--file` (to pick among same-named functions), `--line`, `--kind`, `--pattern`, `--var`, `--bound`; `-l LANG`, `--pack PATH` (repeatable), `--no-verify` (skip solver verification of the scan's flows: a faster build), `--root DIR` (the project root, as for `frame scan`: the files between it and the target are read as context).

Every answer has the same envelope: `result`, the `evidence` it rests on, the `resolution` (how a name became a function: callers and callees match by simple name, not by type), its `limits`, the `index` it was computed over (`files`, `handlers`, `build_ms`, `rebuilt`) and `query_ms`. Call sites carry their line of code. Exit 2 on an unknown tool or missing argument.

```
$ frame query . check --name admin --line 22 --kind guarded_by --pattern is_admin
  "result": {"verdict": "proved", "witness": [],
             "reason": "every feasible path to line 22 passes !(current_user.is_admin) -> abort(403)"},
  "index": {"files": 1, "handlers": 2, "build_ms": 127.5, "rebuilt": true, ...},
  "query_ms": 0.09
```

`--serve` keeps the index in memory: one JSON request per line on stdin (`{"id": 1, "tool": "callers", "args": {"name": "run_query"}}`; `{"tool": "tools"}` lists them), one JSON answer per line on stdout (with the request's `id`). Before each answer it compares the size and mtime of every source file under the project root and the mtime of every directory (an added or removed file), and rebuilds only when something changed, so a coding agent's questions are answered from memory between edits. frame-mcp holds one such process per project.

### `frame inventory [dir]`

Languages, framework packs, manifests and lockfiles, IaC, containers, LLM SDKs and MCP servers, without analysing anything. Dependency files are the ones `frame deps` reads, under the same ecosystem names (OSV's: `PyPI`, `npm`, `Maven`...), each with `read: true`; a declaration `frame deps` does not read on its own (`setup.py`, `Pipfile`, `go.sum`) is listed with `read: false`. Each MCP tool is listed with its capabilities: the kinds of sink its handler and the file's functions it calls reach, whatever the arguments (`ai.mcp_tools` in JSON), so a tool that can run a shell or write files is visible before anyone reads its code: `-f text|json`, `--no-sources` (skip reading source files), `--file-limit N` (default 5000).

### `frame learn-invariants [dir]`

**Experimental.** This command is new and may change; treat its proposals as leads to review, not verdicts.

Propose C/C++ data invariants (`requires` rules, see [ai.md](ai.md#c--c-data-invariants-requires)) from a codebase's own evidence, in three forms: a **tag** rule (a field freed only past a sibling comparison, `free(field) only when <guard>, required`), an **initialized-range** rule (an array indexed only when the index is bounded by a sibling field) and a **type-check-before-use** rule (an accessor called only past a predicate check on its argument). For each operation it proposes the guard a strong majority of the sites already follow; the rule is learned from the majority, never the one buggy site, so the sites that break it are exactly what the engine flags once the rule is applied. The lifetime form is not mined (it is a sequence rule, not a per-site guard a majority can vouch for). It writes a reviewable pack and never changes a scan on its own: `-o/--save PATH` (write the pack, else print), `--threshold F` (least fraction of a field's frees that must follow a rule to keep it, default 0.6), `--min-sites N` (least frees of a field before a rule is proposed, default 3), `--llm` (also ask the configured model to propose rules, each held to the same majority-sites guard before it is kept, so a hallucinated rule the code does not bear out is rejected; needs `FRAME_LLM_*` / `[llm]`), `--file-limit N` (default 5000), `-f text|json`.

### `frame check-change [repo]`

**Experimental.** This command is new and may change; treat its findings as leads to review, not verdicts.

Learn C/C++ data invariants (`requires` rules, as `learn-invariants` does) from the state **before** a change, scan **both** states with them, and report every finding the after state has that the before state did not. The diff covers the engine's own findings and the learned-invariant findings alike, and it tiers the invariant-sourced subset separately (`X from the engine, Y from a learned invariant`, and `new_invariant_findings` in the JSON), so an invariant lead is never mixed with a finding the engine already produces. This removes the noise a single scan cannot avoid: a site that already fails a check (an internal helper that has always indexed without a local bound check) is in both scans and drops out, while a guard the change removes has no match before it and is reported; a guard the change adds shows up as a before-only finding that is now gone. It writes no rule to the project and changes no ordinary scan; the learned pack lives in a temporary directory for the check. When no invariant has enough supporting evidence to learn, the engine's own checks still apply. Give the change as two git refs or as two directories: `--base REF` (the before state) with optional `--head REF` (the after state, default the working tree), or `--before DIR --after DIR` (explicit trees, no git). Flags: `-l/--language c|cpp` (default `c`), `--threshold F` (least fraction of a field's sites that must follow a rule to learn it, default 0.6), `--min-sites N` (least sites before a rule is learned, default 3), `--no-builtin-packs` (do not apply the built-in packs while scanning), `-f text|json`. Exit status is 1 when the change introduces a new violation, else 0.

### `frame packs list | check`

`list` shows the packs a scan would load (`--language LANG`, `--project DIR`); `check PATH...` validates pack files.

### `frame kb`

| Subcommand | |
|---|---|
| `pull` | download into the cache: `--project DIR`, `--languages a,b`, `--all`, `--revision R`, `--source S`, `--lock` (write `.frame/kb.lock`), `--advisories` (advisories instead of packs), `--ecosystems a,b` (with `--advisories`: these instead of the project's, e.g. `Debian:12` for an image) |
| `status` | which revisions a scan of the project uses: `--project DIR`, `-f text|json` |
| `build PACKS_DIR OUT` | lay out a packs revision for a mirror: `--revision R`, `--specs DIR` (spec tables to include) |
| `build-advisories INPUTS... OUT` | for dataset maintainers: an advisories revision from OSV exports (and SUSE's patch OVAL files, `suse.linux.enterprise.15-spN-patch.xml.gz`, for SLES with `--ecosystems SUSE`): `--revision R`, `--ecosystems a,b`, `--functions DIR` (vulnerable functions), `--mitigations DIR` (curated configuration mitigations) |
| `mine-functions INPUTS...` | for dataset maintainers: vulnerable functions from advisories' fix commits: `--out DIR`, `--existing DIR` (curated entries, which win), `--ecosystems a,b`, `--limit N`, `--cache DIR`, `--recorded DIR` (commits on disk instead of GitHub), `--since TIMESTAMP` (resume after the last run's `resume_after`), `--only IDS` (only these advisories: a comma list, a file of ids, or a `needs-curation.json`); uses `GITHUB_TOKEN` when set |

### `frame solve`, `check`, `parse`, `repl`

The separation logic engine; flags in [engine.md](engine.md).

`frame <command> --help` prints the same flags.

## Environment variables

The environment holds what belongs to the machine running Frame. Each variable wins over its key in the config file.

| Variable | Key | |
|---|---|---|
| `FRAME_LLM_BASE_URL`, `FRAME_LLM_MODEL` | `llm.base_url`, `llm.model` | the model for `--ai`, `fix`, `exploit` and the hunt ([ai.md](ai.md)) |
| `FRAME_LLM_API_KEY` | (`llm.api_key_env` names another) | the endpoint's key |
| `FRAME_KB` | `kb.enabled` | `off` uses built-in packs only and no advisories |
| `FRAME_KB_SOURCE`, `FRAME_KB_CACHE` | `kb.source`, `kb.cache` | where packs come from and where the knowledge base is cached |
| `FRAME_ADVISORIES_SOURCE` | `sca.advisories_source` | where advisories come from |
| `FRAME_REGISTRY_CACHE` | `sca.registry_cache` | registry metadata for `--plan --registry` |
| `FRAME_BACKPORT_CACHE` | `sca.backport_cache` | OSV records and fix commits for `--backport` |

These variables are no longer read. A command warns about any that is still set, naming its replacement:

| Retired variable | Use instead |
|---|---|
| `FRAME_LLM_TEMPERATURE`, `FRAME_LLM_MAX_TOKENS`, `FRAME_LLM_TIMEOUT`, `FRAME_LLM_TOTAL_TIMEOUT`, `FRAME_LLM_JSON_MODE` | `llm.temperature`, `llm.max_tokens`, `llm.timeout`, `llm.total_timeout`, `llm.json_mode` |
| `FRAME_LLM_STREAM`, `FRAME_LLM_STREAM_STALL`, `FRAME_LLM_OUTAGE_WAIT`, `FRAME_LLM_CACHE` | `llm.stream`, `llm.stream_stall_timeout`, `llm.outage_wait`, `llm.cache_path` |
| `FRAME_LLM_CONTEXT_LINES`, `FRAME_LLM_MAX_CONTEXT_CHARS`, `FRAME_LLM_DROP_THRESHOLD`, `FRAME_LLM_TRIAGE_AGENTIC`, `FRAME_LLM_MAX_TOOL_STEPS` | `llm.context_lines`, `llm.max_context_chars`, `llm.drop_threshold`, `llm.triage_agentic`, `llm.max_tool_steps` |
| `FRAME_LLM_AGENT_MAX_TOKENS`, `FRAME_LLM_AGENT_CONTEXT_BUDGET_CHARS`, `FRAME_LLM_AGENT_RETRIES` | `llm.agent_max_tokens`, `llm.agent_context_budget_chars`, `llm.agent_retries` |
| `FRAME_LLM_EXPLOIT_MAX_STEPS`, `FRAME_LLM_HUNT_MAX_STEPS`, `FRAME_LLM_TRAJECTORY_DIR` | `llm.exploit_max_steps`, `llm.hunt_max_steps`, `hunt.trajectory_dir` |
| `FRAME_LLM_REPO_ROOT` | `frame scan --root` (a directory scan uses the scanned directory) |
| `FRAME_GENERATED_LINE_THRESHOLD`, `FRAME_AGGRESSIVE_DETECTORS` | `engine.generated_line_threshold`, `engine.aggressive_detectors` |

## Python API

```python
from frame.sil import FrameScanner

result = FrameScanner(language="python").scan_file("app.py")
for vuln in result.vulnerabilities:
    print(f"{vuln.cwe_id}: {vuln.description}")

results = FrameScanner(packs=["security/acme.toml"]).scan_directory("src/", pattern=None)
```
