<p align="center">
  <img src="https://raw.githubusercontent.com/lambdasec/frame/main/assets/logo.svg" alt="Frame" width="400">
  <p align="center">
    <strong>The sound, open security agent for modern apps: code, dependencies, secrets, infrastructure, AI, and the running app, in one tool</strong>
  </p>
  <p align="center">
    <a href="https://github.com/lambdasec/frame/actions/workflows/tests.yml"><img src="https://github.com/lambdasec/frame/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
    <a href="https://pypi.org/project/frame-security/"><img src="https://img.shields.io/pypi/v/frame-security" alt="PyPI version"></a>
    <a href="https://pepy.tech/projects/frame-security"><img src="https://static.pepy.tech/personalized-badge/frame-security?period=monthly&units=INTERNATIONAL_SYSTEM&left_color=GREY&right_color=GREEN&left_text=downloads%2Fmonth" alt="PyPI Downloads"></a>
    <a href="https://github.com/marketplace/actions/frame-security-scan"><img src="https://img.shields.io/badge/Marketplace-Frame%20Security%20Scan-blue?logo=github" alt="GitHub Marketplace"></a>
    <a href="https://github.com/lambdasec/frame/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue" alt="License"></a>
  </p>
</p>

Frame finds vulnerabilities by **following attacker data through your code**, across functions, files and layers, and **proves each finding with a solver** instead of pattern-matching. One open tool covers what a modern app needs secured: its code, dependencies, secrets, infrastructure, AI calls, and the running app itself. It runs offline, and the same soundness that keeps false alarms down lets it exploit a finding to confirm it, then prove a fix actually removed the bug.

<p align="center"><img src="https://raw.githubusercontent.com/lambdasec/frame/main/assets/chart-ai-sast.svg" alt="XBOW / ZeroPath AI-SAST benchmark: Frame 78.8% technical and 87.5% business-logic detection, level with ZeroPath and ahead of Semgrep, Snyk and Bearer" width="760"></p>

Where a team runs Semgrep for code, Snyk or Endor Labs for dependencies, gitleaks for secrets and checkov for infrastructure, Frame is one tool that does all of it, proves what it reports, and stays free and local. It is a genuine alternative to Semgrep, Snyk, Endor Labs, Veracode and ZeroPath: open where they are closed, sound where they pattern-match, and complete where they cover one layer. The numbers are in [Benchmarks](#benchmarks).

## One agent, the whole lifecycle

Most tools cover one slice: a SAST linter, an SCA platform, a secrets scanner, or an autonomous pentester. Frame is one agent that runs the whole loop, from the code to the running app, and carries every finding up an **evidence ladder** so you always know how far it was proved:

<p align="center"><code>matched&nbsp;→&nbsp;data-flow&nbsp;→&nbsp;solver-verified&nbsp;→&nbsp;exploit-confirmed&nbsp;→&nbsp;runtime-confirmed</code></p>

A pattern match is a lead; a solver-verified finding is proved reachable; an exploit-confirmed one triggered a fault in your own code; a runtime-confirmed one is a multi-step exploit chain confirmed against the running app, decided by an external oracle and recorded request by request. The same evidence model spans every layer:

| Capability | Frame | Rule SAST | SCA platform | Commercial AI SAST | Pentest agent |
|---|:--:|:--:|:--:|:--:|:--:|
| Taint / dataflow detection | ✓ | ✓ | ~ | ✓ | ✗ |
| Symbolic proof of reachability (SL/Z3) | ✓ | ✗ | ✗ | ✗ | ✗ |
| Dependencies by reachability | ✓ | ~ | ✓ | ✓ | ✗ |
| Secrets + git history | ✓ | ~ | ~ | ✓ | ✗ |
| IaC policy, Z3-decided | ✓ | ~ | ✗ | ~ | ✗ |
| AI-app / LLM + MCP security | ✓ | ✗ | ✗ | ~ | ✗ |
| Authorization / business logic, by intent | ✓ | ✗ | ✗ | ~ | ~ |
| Exploit + proof-carrying reproduction | ✓ | ✗ | ✗ | ~ | ✓ |
| Agentic runtime pentesting | ✓ | ✗ | ✗ | ✗ | ✓ |
| Automated fix + retest | ✓ | ~ | ~ | ~ | ~ |
| Open, self-hostable, reproducible | ✓ | ~ | ✗ | ✗ | ~ |

Only Frame's column is full top to bottom, and the proof and AI-app rows are empty for everyone else. Columns are tool categories, not single products, marked by what each generally does; `~` means partial.

## What Frame scans

- **Code, across files, in five languages**: Python, JavaScript/TypeScript, Java, C# and C/C++. A request that enters a controller and reaches a query three files away is one finding, not a lead. 100+ finding types, from SQL injection and SSRF to IDOR and C/C++ memory safety, each proved by taint or by the separation logic engine. [121 framework packs](https://github.com/lambdasec/frame/blob/main/docs/coverage.md) (Flask, Django, Spring, ASP.NET, Express, and more), plus your own stack in one TOML file.
- **Access control and business logic, with an agent the engine directs ([`--hunt`](https://github.com/lambdasec/frame/blob/main/docs/ai.md#hunting-business-logic-flaws---hunt))**: the flaws that turn on intent, in one hunt whose comma-separated classes are **authz** (IDOR, missing authorization, privilege escalation, mass assignment; also as the shorthand [`--hunt-authz`](https://github.com/lambdasec/frame/blob/main/docs/ai.md#hunting-authorization-flaws---hunt-authz)), **limits** (missing bounds on client-chosen numbers, NaN included), **race**, **workflow** (a skipped step or one-time token), **replay** (a state change accepted twice), and **bruteforce** (no attempt limit). The engine plans the work unit by unit and answers the model's questions; every handler gets a verdict, and a finding is verified only when an engine check refutes the protection on a feasible path (Z3 names the value that gets through), never on the model's say-so. What the code cannot decide is reported as unresolved, not called safe, and what a hunt learns is saved as `[[invariant]]` pack entries that every later scan rechecks with no model, so the rule holds in CI. 22 of 30 real advisories on BAC-Bench, ahead of ABSENTIA's 19; CodeQL and Semgrep find none.
- **Dependencies, by reachability**: lockfiles of 11 ecosystems plus C/C++ and vendored copies, matched against OSV offline, ranked by whether attacker data actually reaches the vulnerable function, with upgrades Frame plans, applies and verifies against your tests, plus licence policy, SBOM and VEX.
- **[Secrets](https://github.com/lambdasec/frame/blob/main/docs/secrets.md), including git history**: credential-named values and 15 providers' key formats (AWS, GitHub, Stripe, OpenAI, and more), in code and in every commit the history ever added, with optional live verification against the provider's own API so a real leak is told from a test fixture.
- **Infrastructure as code**: Kubernetes against the Pod Security Standards (matching the admission controller's own evaluator), Dockerfiles as BuildKit parses them, Terraform as HCL evaluates it (AWS, Azure, Google Cloud), and CloudFormation with its intrinsic functions. Every policy is decided with Z3, and what depends on values the files do not give is reported as undecided, not guessed.
- **Containers**: OS packages read from an image's layers (Debian, Ubuntu, Alpine, RHEL and more) and matched against the distributions' own advisories.
- **[AI applications](https://github.com/lambdasec/frame/blob/main/docs/llm-security.md)**: prompt injection, model output reaching a sink, and MCP servers, including hidden instructions in tool metadata that the person approving the tool cannot see, mapped to the OWASP LLM Top 10.
- **[The running app](https://github.com/lambdasec/frame/blob/main/docs/usage.md#runtime-pentesting-api), with an agent**: authenticated HTTP and browser sessions, multi-account authorization testing with cases nominated from the engine's own facts, observable exploit replay with conservative fix retesting (a blocked replay is never called fixed), an attack-surface inventory that unions source routes, traffic and API definitions, out-of-band callbacks for blind bugs, concurrency-invariant checks and resumable campaigns. And an adaptive, model-in-the-loop exploit driver ([`frame exploit --dynamic`](https://github.com/lambdasec/frame/blob/main/docs/ai.md#dynamic-chain-exploitation-frame-exploit---dynamic)) that re-plans from each live response to compose a multi-step chain a fixed script cannot, discovering the deployment's real paths and parameters at run time, and records the confirmed chain at `runtime-confirmed`, the top of the ladder. Every step is offline-reproducible; a live run is budget-bounded and origin-scoped.

## Why it is different

- **Sound, not pattern-based**: findings are proved by a solver (its own [separation logic engine](https://github.com/lambdasec/frame/blob/main/docs/engine.md) on Z3: entailment, frame inference, bi-abduction, countermodels), so there are fewer false alarms and a fix can be proved to remove the bug.
- **Proof-carrying findings**: a finding the solver proves reachable becomes a runnable test that triggers it in your own code, raised to the `exploit-confirmed` level when the fault is actually observed, a true positive by construction. `frame scan --confirm-proofs` compiles C integer-overflow and out-of-bounds findings with the solver's own inputs under AddressSanitizer and UndefinedBehaviorSanitizer (no model). `frame exploit --deps` drives your app to the sink for injection flows and vulnerable dependency calls in Python, JavaScript/TypeScript, Java and C#, confirmed by a spy that only counts data arriving through your own code; with `--check-fixed` the same test proves a fix removed the flow. ([AI layer](https://github.com/lambdasec/frame/blob/main/docs/ai.md#proof-carrying-findings---confirm-proofs))
- **Open rules and advisories, as data**: framework packs and the full advisory database ship as versioned public datasets, [`lambdasec/frame-kb`](https://huggingface.co/datasets/lambdasec/frame-kb) and [`lambdasec/frame-advisories`](https://huggingface.co/datasets/lambdasec/frame-advisories) (rebuilt daily), updated between releases and pinnable for air-gapped CI. Nothing in them runs.
- **Built for the AI-coding era**: scan only what changed, baseline what you accept, `verify` that a fix removed the bug, `diff` two scans to see what a pull request introduced, and fail CI only on proven findings (`--fail-on-evidence`). Reports as SARIF, JSON, Markdown (pull-request comments), GitLab SAST and SonarQube; a [GitHub Action](https://github.com/marketplace/actions/frame-security-scan), a pre-commit hook, and an [MCP server](https://github.com/lambdasec/frame-mcp) for Claude Code, Codex, Cursor and other coding agents. `frame query` lets any agent ask the engine directly (handlers, callers, data flows, the guards on a line, whether a claim holds on every feasible path), with no model.
- **Runs on open models, local or hosted**: an optional LLM layer adds recall for business-logic and authorization flaws, triages, and proposes fixes the sound core then verifies; it works with any OpenAI-compatible model, including on-device.
- **One config file**: every setting in `.frame.toml` (or `[tool.frame]` in `pyproject.toml`), checked strictly, with one precedence order: flag, then environment variable, then file, then default. [Example configs](https://github.com/lambdasec/frame/blob/main/examples/configs/README.md).

## Quick start

```bash
pip install "frame-security[scan]"
frame scan src/
```

A three-file Flask app, where the request enters in `app.py` and the query runs in `services/orders.py`:

```python
# shop/app.py
@app.route("/orders")
def list_orders():
    customer = request.args.get("customer", "")
    return jsonify(orders.for_customer(customer))

# shop/services/orders.py
def for_customer(name):
    cur.execute("SELECT * FROM orders WHERE customer = '" + name.strip() + "'")
```

```console
$ frame scan benchmarks/exemplars/quickstart --root benchmarks/exemplars/quickstart
1. [CRITICAL] 🔴 sql_injection
   Location: benchmarks/exemplars/quickstart/shop/services/orders.py:8:4
   Description: Tainted data from 'customer' flows to sql sink
   CWE: CWE-89
   Data flow: shop/app.py:11 -> shop/services/orders.py::for_customer(name)
...
Scanned 4 files: 2 findings (2 critical)
```

Use a placeholder query, or wrap the value in `int()`, and the finding goes away.

For dependencies (advisories come from [`lambdasec/frame-advisories`](https://huggingface.co/datasets/lambdasec/frame-advisories), cached once, then offline):

```bash
frame kb pull --advisories            # cache the advisories once (then everything runs offline)
frame deps --vulns                    # vulnerable dependencies, and whether your code calls the vulnerable function
frame deps --vulns --apply --relock   # upgrade, re-lock, report what is left
frame scan . --sca                    # attacker data reaching a vulnerable function, at the call site
```

For secrets, infrastructure and a repo inventory:

```bash
frame scan . --verify-secrets         # credentials in code, checked live against the provider
frame history .                        # credentials anywhere in the git history
frame iac .                            # Kubernetes, Dockerfiles, Terraform, CloudFormation (or frame scan . --iac)
frame inventory .                      # languages, frameworks, dependencies, IaC, containers, AI SDKs, MCP tools
```

With a model (any OpenAI-compatible endpoint, local or hosted; [AI layer](https://github.com/lambdasec/frame/blob/main/docs/ai.md)):

```bash
export FRAME_LLM_BASE_URL=http://localhost:47317/v1  FRAME_LLM_MODEL=<model>   # or [llm] in .frame.toml
frame scan src/ --ai                  # LLM detection and triage on top of the engine
frame scan . --hunt-authz             # hunt for broken access control, a verdict on every handler
frame fix app.py --guidance findings.json --diff   # patch, re-scan, confirm
```

## Benchmarks

<p align="center"><img src="https://raw.githubusercontent.com/lambdasec/frame/main/assets/chart-owasp.svg" alt="OWASP score by language: Frame 80.9 Python, 81.5 Java, 80.3 C#, 54.4 C/C++, 43.0 JavaScript; Semgrep 4.5, 15.7, 14.2, -14.9, 10.0" width="760"></p>

<p align="center"><img src="https://raw.githubusercontent.com/lambdasec/frame/main/assets/chart-cross-file.svg" alt="Cross-file flows: Frame finds 10/10 in four real apps with 0 false alarms on 33 safe twins; CodeQL 7/10 with 5 false alarms; Semgrep stock packs 7/10 with 21" width="760"></p>

<p align="center"><img src="https://raw.githubusercontent.com/lambdasec/frame/main/assets/chart-bacbench.svg" alt="BAC-Bench, 30 real broken-access-control advisories: Frame detects 22/30 and pairs 11/30; ABSENTIA 19/30 and 17/30; a single agent 3/30; CodeQL and Semgrep 0/30" width="760"></p>

| Benchmark | What it measures | Frame | Comparison |
|-----------|------------------|-------|------------|
| [XBOW / ZeroPath](https://github.com/lambdasec/frame/blob/main/benchmarks/xbow_zeropath/REPORT.md) | AI-SAST on 39 web-vuln apps | detect **78.8%**, FP **26.3%** | ZeroPath 80% / 25%, Semgrep 54% / 45% |
| [Endor Labs corpus](https://github.com/lambdasec/frame/blob/main/benchmarks/endor_corpus/README.md) | 187 vulns in 5 production apps | recall **0.71**, precision **0.85** (engine alone 0.55 / 0.59) | Semgrep 0.55 / 0.47 |
| [BAC-Bench](https://github.com/lambdasec/frame/blob/main/benchmarks/bacbench/REPORT.md) | Broken access control, 30 real advisories | **22/30** found, 11 paired | ABSENTIA 19 / 17, CodeQL and Semgrep 0 |
| [RealVuln IDOR/BOLA](https://github.com/lambdasec/frame/blob/main/benchmarks/realvuln_authz/REPORT.md) | Broken authorization, 4 real apps | **6/8** found, precision **1.00** | 0 false positives on safe controls |
| [PentestBench (LLM-judged)](benchmarks/pentesting/README.md#pentestbench-results) | White-box pentesting, 17 apps | Frame + Haiku 5.5 **15/17** apps, **76.99%** pooled F1 | Frame symbolic **13/17** apps, **40.40%** pooled F1, same judge |
| [CVE-Bench](https://github.com/lambdasec/frame/blob/main/benchmarks/cve_bench/README.md) | Detect, exploit, fix on 10 live CVEs | **5 / 4 / 4** of 10 | each stage verified on a live target |
| [SusVibes](https://github.com/lambdasec/frame/blob/main/benchmarks/susvibes/README.md) | 181 real-CVE Python pairs | recall **0.14**, precision **0.56** | Semgrep 0.06 / 0.55 |
| [Cross-file exemplars](https://github.com/lambdasec/frame/blob/main/benchmarks/exemplars/README.md) | Hand-labelled precision on 4 real apps | **98%** | CodeQL 95% |

Methods and every suite, including SL-COMP for the engine, are in [benchmarks/README.md](https://github.com/lambdasec/frame/blob/main/benchmarks/README.md).

## Documentation

The [documentation index](https://github.com/lambdasec/frame/blob/main/docs/README.md) lists every guide.

| | |
|---|---|
| [Usage](https://github.com/lambdasec/frame/blob/main/docs/usage.md) | Scanning, baselines and `verify`, the GitHub Action, pre-commit hook, MCP server and agent skill, engine queries (`frame query`), suppressions, configuration, the knowledge base, every command and flag, environment variables, Python API |
| [Dependencies](https://github.com/lambdasec/frame/blob/main/docs/dependencies.md) | Supported ecosystems, advisories, reachability, upgrade plans, code mitigation, licences, SBOM, VEX, container images, CI |
| [Coverage](https://github.com/lambdasec/frame/blob/main/docs/coverage.md) | Cross-file resolution per language, supported frameworks, writing a pack, every vulnerability class |
| [Secrets](https://github.com/lambdasec/frame/blob/main/docs/secrets.md) | Hardcoded credentials by name and by provider format, git-history scanning, live verification with each provider and exactly what it sends |
| [AI app security](https://github.com/lambdasec/frame/blob/main/docs/llm-security.md) | Prompt injection, model output as taint, MCP tools and tool-metadata attacks, the OWASP LLM Top 10 |
| [Infrastructure as code](https://github.com/lambdasec/frame/blob/main/docs/iac.md) | Kubernetes, Dockerfiles, Terraform and CloudFormation, how close they are to Kubernetes, BuildKit and HCL, writing policies, how Z3 decides them |
| [AI layer](https://github.com/lambdasec/frame/blob/main/docs/ai.md) | Detect, triage, the authorization and business-logic hunts, invariants as data, exploit, fix, and proof-carrying reproductions, with any OpenAI-compatible model, including on-device; [session tools](docs/usage.md#structured-session-tools) add named HTTP/browser accounts, and the [runtime pentesting API](docs/usage.md#runtime-pentesting-api) adds case nomination, observable exploit replay and fix retesting, an attack-surface inventory, managed budgets, out-of-band callbacks, concurrency invariants and resumable campaigns |
| [Separation logic engine](https://github.com/lambdasec/frame/blob/main/docs/engine.md) | The prover under the scanner: capabilities, syntax, CLI, Python API, SL-COMP results |
| [Roadmap](https://github.com/lambdasec/frame/blob/main/docs/roadmap.md) | What is built, the approximations kept, and what is next |
| [Examples](https://github.com/lambdasec/frame/blob/main/examples/README.md) | Runnable walkthroughs with real output: dependencies end to end, mitigations, adapting to a breaking upgrade, malicious packages, container runtimes, secrets, Kubernetes, AI apps and MCP servers, business-logic limits, engine queries, configuration files |
| [Exemplars](https://github.com/lambdasec/frame/blob/main/benchmarks/exemplars/README.md) | The quickstart app, a vulnerable and safe app per framework, and the cross-file comparison |
| Open datasets | Framework packs and spec tables, [`lambdasec/frame-kb`](https://huggingface.co/datasets/lambdasec/frame-kb); the OSV advisory database rebuilt daily, [`lambdasec/frame-advisories`](https://huggingface.co/datasets/lambdasec/frame-advisories) |

## Community

- **Ask a question or share an idea** in [Discussions](https://github.com/lambdasec/frame/discussions).
- **Report a false positive or a missed vulnerability** with the [issue forms](https://github.com/lambdasec/frame/issues/new/choose): they are the most useful reports a scanner gets.
- **Report a vulnerability in Frame itself** privately, as described in the [security policy](https://github.com/lambdasec/frame/blob/main/SECURITY.md), which also lists exactly what Frame runs and sends (by default: no project code executed, nothing fetched during a scan, no telemetry).
- **What changed** in each release is in the [changelog](https://github.com/lambdasec/frame/blob/main/CHANGELOG.md).

## Contributing

Contributions are welcome, and most of what Frame knows is data anyone can extend: a framework is one TOML pack plus a vulnerable and safe app pair. [CONTRIBUTING.md](https://github.com/lambdasec/frame/blob/main/CONTRIBUTING.md) covers setup, the principles every change follows, and how to add a pack, a source or sink, a flag or a parser.

```bash
pip install -e ".[dev]"
python -m pytest tests/ -n auto
ruff check frame tests benchmarks
```

## License

[Apache 2.0](https://github.com/lambdasec/frame/blob/main/LICENSE)
