# Roadmap

Frame is the open-source application security platform: code (SAST), dependencies (SCA), secrets, infrastructure and containers, AI application security, all on one engine, where every finding says how strongly it is proven. An LLM, frontier or local, stays an optional add-on at every stage.

## Principles

- **One engine, reused everywhere.** The program model (SIL, the project index, canonical call ids, taint, Z3) serves every domain: SCA reachability is "is this vulnerable function called", AI-app security is taint with new source and sink kinds, and proof generation solves the same path conditions for the concrete inputs that reach a finding.
- **Knowledge is data.** What Frame knows about languages, frameworks, rules, advisories and secret formats lives in versioned, data-only files (TOML/JSON), not in the engine. No framework or benchmark name is special-cased in the core.
- **Every finding carries its evidence.** One finding model across all domains, with an evidence level (matched, llm-detected, llm-verified, data-flow, solver-verified, exploit-confirmed). Fingerprints, baselines, `verify`, SARIF, the GitHub Action, the pre-commit hook and MCP work the same for every category.
- **No benchmark-specific behaviour.** Every change is checked against the full benchmark sweep (identical results unless the change intends otherwise), and solver changes against every SL-COMP division.

## Built

- **SAST** across Python, JavaScript/TypeScript, Java, C# and C/C++: cross-file taint, 100+ finding types, 121 framework packs, C/C++ memory safety decided by the separation logic engine. ([coverage](coverage.md), [engine](engine.md))
- **SCA** for 11 ecosystems plus C/C++ and vendored copies: offline OSV matching, reachability ranking, upgrade plans Frame applies and verifies, code and configuration mitigations, licences, SBOM, VEX, container images. ([dependencies](dependencies.md))
- **Secrets** by name and by provider format, in code and across git history, with live verification. ([secrets](secrets.md))
- **Infrastructure as code**: Kubernetes, Dockerfiles, Terraform (AWS, Azure, Google Cloud) and CloudFormation, every policy decided with Z3. ([iac](iac.md))
- **Authorization hunting**: an agentic hunt for broken access control and business-logic flaws, directed by the engine, with a verdict on every handler and the code they rely on; 22 of 30 on BAC-Bench. ([AI layer](ai.md#hunting-authorization-flaws---hunt-authz))
- **AI application security**: prompt injection, model output as taint, MCP tools and tool-metadata attacks. ([LLM and MCP](llm-security.md))
- **The knowledge base as open data**: framework packs ([`lambdasec/frame-kb`](https://huggingface.co/datasets/lambdasec/frame-kb)) and the OSV advisory database rebuilt daily ([`lambdasec/frame-advisories`](https://huggingface.co/datasets/lambdasec/frame-advisories)), pinnable for air-gapped CI.
- **One configuration**: every setting in one file (`.frame.toml` or `[tool.frame]`), validated strictly, resolved as flag, then environment variable, then file, then default. The environment holds only the model endpoint, the knowledge base's switch, sources and caches (9 variables, down from 33); a retired variable is warned about with its replacement. ([usage](usage.md#configuration))
- **Proof-carrying findings**: a finding the engine proved reachable becomes a runnable test that triggers it, raised to the `exploit-confirmed` evidence level when the fault is observed. C integer and out-of-bounds findings compile and run under the sanitizers with the solver's own inputs (`frame scan --confirm-proofs`, no model; `--reproduce-proofs` for input from stdin/argv). `frame exploit --deps` drives dependency flows and code taint flows to the sink through the project in Python, JavaScript/TypeScript, Java and C#, confirmed by a spy that counts only data arriving through the project's own code (an injected sink interface is proxied; any other Java/C# sink is hooked at its call site's arguments, with nothing attached at run time). `--check-fixed` re-runs the confirmed driver against a fixed copy: the fix is proved only when the driver still runs there and no longer reaches the sink. ([AI layer](ai.md#proof-carrying-findings---confirm-proofs))
- **Business-logic hunting**: `frame scan --hunt CLASSES` runs the hunt's pipeline for `limits`, `race`, `workflow`, `replay` and `bruteforce`, each corroborated by an engine check (`lower_bound` / `upper_bound` with a Z3 witness, NaN included; `guarded_by`; `atomic_write` over locks, atomic and conditional writes, claims and version fields across ORMs; `attempt_limit` over limiters and stored lockouts). A held-out benchmark of real advisories keyed before tuning is `benchmarks/logicbench`. ([AI layer](ai.md#hunting-business-logic-flaws---hunt))
- **Invariants as data**: `[[invariant]]` pack entries (a bound on a stored field, a check a write requires) are checked by the engine on every scan with no model, in Python, JavaScript/TypeScript, Java and C#; `--save-invariants` writes the rule behind each engine-backed hunt finding, so what an agent found once is enforced in CI. ([AI layer](ai.md#invariants-as-data---save-invariants))
- **The engine as a query service**: `frame query` answers the hunt's engine queries (handlers, callers, callees, data flows, the guards on a line, a claim decided over the feasible paths) for any agent, each with its evidence, resolution and limits; `--serve` keeps the project's index warm between edits, and frame-mcp exposes the queries as `engine_*` tools. ([usage](usage.md#frame-query-dir-tool))
- **Distribution**: PyPI `frame-security`, the [GitHub Action](https://github.com/marketplace/actions/frame-security-scan) (`lambdasec/frame-action@v1`), a pre-commit hook, and an [MCP server](https://github.com/lambdasec/frame-mcp). On each 1.x release the `v1` tag moves to it.

The engine audit that removed every framework and benchmark heuristic from the core (so all of the above is data, not special cases) is complete; the git history has the stage-by-stage record.

## What's next

### Autonomous web pentesting

Work through these phases in order. Reuse the engine, hunts and evidence model;
keep runtime observations distinct from static reachability. The evaluation plan
and recorded local results live in [the pentesting evaluation](../benchmarks/pentesting/README.md).

1. **Authenticated sessions and browser access** (built).
   - [x] Isolated HTTP identities, cookie and token sessions, form/JSON login,
     explicit identity verification, expiry detection and redirect boundaries.
     Initial Python API and runnable local example built; 17/17 loopback transport
     regression checks pass, with no model calls. Token extraction/refresh is still
     caller-managed; this is not yet a live application discovery score.
   - [x] Browser login and browser-to-HTTP session transfer, CSRF refresh, configured
     multi-step/TOTP login and authenticated browser actions.
     Optional Playwright/Chromium API built, with explicit redirect hops, cookie-only
     transfer, rotating input/meta/JSON CSRF tokens and sanitized errors. The expanded
     local evaluation passes 43/43 checks (including the real browser example),
     with zero model calls; dedicated browser CI requires execution rather than skips.
   - [x] Expose the session tools to the exploit agent with recorded evidence.
     `frame exploit --sessions FILE` offers named HTTP/browser accounts, configured
     host-side login/action recipes, one shared request budget and redacted JSON/
     trace observations. No shell tool is exposed in this mode; success still
     requires the external oracle. The expanded evaluation passes 63/63 checks,
     including scripted agents and a local native Messages API fixture, with zero
     provider model calls. This is integration coverage, not live discovery recall.
2. **Multi-account authorization testing** (built, less the live application adapters):
   replay owner/other-user/other-tenant/admin/anonymous requests against explicit
   access expectations; verify returned objects and state, connect the results to
   authorization-hunt leads, include correct denials.
   - [x] `check_access` / `check_write` compare reads and one write across identities
     against exact private JSON fields, with protected, tenant and admin controls;
     expired sessions or absent owner evidence stay inconclusive, and `link_case`
     attaches a configured case to one uniquely identified handler.
   - [x] `nominate_cases` ranks the handlers worth a case from engine facts only (an
     unprotected resource-reaching handler, an authorization-soundness lead, or a
     protected handler to test for IDOR), returning leads that state the fixture
     evidence the operator must supply; the engine invents no URL or private value.
   - [x] `AuthorizationHarness` authenticates a set of accounts once under one request
     budget and runs completed cases; the VAmPI/crAPI suites are configurations of it.
   This is a deterministic live HTTP check against caller-given policy. It does not
   use Z3 or infer policy from code; nomination points testing at the handlers, the
   operator supplies the fixture evidence. Live VAmPI/crAPI target adapters remain.
3. **Built-in exploit verification and replay** (built): `run_replay` drives a request
   through an identity and applies an observable oracle (private object fields, a
   reflected marker, a redirect off origin, a status differential), keeping the
   request and response as redacted evidence; a confirmed check serialises to a JSON
   replay that reruns deterministically. `retest_fix` calls a fix `fixed` only when
   the replay still executes and the signal is gone: a failed login, a transport
   failure, an unreachable target or a broken replay is `unverified`, never a fix.
4. **Runtime attack-surface inventory** (built): `build_inventory` unions declared
   operations (OpenAPI documents, via the engine's reader) with recorded traffic,
   matches each observed request to a templated operation and each operation to its
   source handler, and reports discovered/reached/tested/blocked per operation and
   identity; unmatched traffic is listed, never dropped.
5. **Managed execution** (built): `ManagedRun` enforces an origin allowlist
   (`NetworkBoundary`), a shared request budget, bounded concurrency and a wall-clock
   deadline in code, and records a version manifest. A prompt claiming isolation is
   not an isolation boundary; this is not an OS/network sandbox, and running an
   untrusted target still needs a real worker boundary. The executor is local today.
6. **Out-of-band verification** (built): `CallbackCollector` is a self-hostable HTTP
   callback listener with unique attempt ids and delayed-event correlation
   (`wait_for`); a DNS listener feeds the same collector through `record("dns", ...)`.
   Each callback is kept as replay evidence. An operator runs the DNS authority.
7. **Stateful workflow and concurrency testing** (built): `WorkflowTest` owns fixture
   setup and cleanup (cleanup always runs), drives an action sequence, fires one action
   as a bounded concurrency burst, and checks observable business-state invariants on
   the read-back value, exercising the races the atomic-write hunt flags.
8. **Resumable campaigns** (built): `Campaign` is a durable JSON record of hypotheses,
   idempotent operations, redacted evidence and coverage/cost; it never persists
   credentials, `load` recovers an interrupted run, `completed` skips finished
   operations, and `retest_for_changes` reopens the hypotheses in a changed file.
9. **Adaptive chain exploitation** (built): `frame exploit --dynamic` drives a
   model-in-the-loop HTTP driver (`frame/sil/proof_dynamic.py`) that re-plans from live
   target responses to confirm a multi-step web exploit chain, with success decided
   outside the model by an external oracle (`--success-check CMD` or `--success-contains`).
   A confirmed chain is a first-class `exploit_chain` finding (`VulnType.EXPLOIT_CHAIN`,
   CWE-840) carrying the ordered, redacted request/response steps (`Vulnerability.chain`,
   SARIF `threadFlows`) and raised to the `runtime-confirmed` rung, the only rung an
   external oracle decides. Deterministic CI coverage via `tests/test_proof_dynamic.py`
   and the loopback lab in `benchmarks/pentesting/dynamic/`; shipped in 1.5.0.

Evaluation: free deterministic local checks on every slice (now 101/101 offline, no
model calls), then pinned VAmPI/crAPI application cases and CVE-Bench execution
oracles. Keep development cases separate from a frozen held-out set; report coverage,
confirmed recall, negative controls, replay/fix success, time and model cost
separately. BAC-Bench remains a source-level, positive-only evaluation, not a
live-pentest precision score. No new live scores are claimed until those adapters and
targets have actually run.

For paid model testing, use Frame's native Anthropic Messages API with Haiku,
and record the cases, step and token limits, and actual usage.

### Continuing work

- **Data**: the advisory database (daily) and vulnerable-function mappings (weekly) are rebuilt by jobs on their own. Vendored C/C++ libraries and curated configuration mitigations grow by hand, each entry added from the advisory text and upstream source.
- **Recall on held-out benchmarks**: BAC-Bench and `benchmarks/logicbench` (blind first run 3/32) measure the hunts; gaps they expose are fixed in the engine or the packs, never as benchmark-shaped rules.

New work is proposed in [Discussions](https://github.com/lambdasec/frame/discussions) and added here when it is taken up.

## Approximations kept

These are deliberate, documented limits rather than open bugs. Lowering is guarded by `tests/test_metamorphic*.py` (each seed flow rewritten without changing its meaning must keep its finding) and `tests/test_lowering_coverage*.py` (data-carrying syntax must not fall back to a variable named by its text); no frontend has strict xfails left.

- **Reproduction**: a fix that leaves attacker data reaching the sink but makes it safe (a sanitize-in-place, or a dependency upgrade that keeps the call) does not flip a reachability reproduction and is certified by a re-scan instead. A Java/C# call-site hook sees the marker in text, arrays, collections and bytes, not inside a stream, and a sink reached only through a method reference or reflection has no call to hook.
- **Browser access**: same-origin cookie-backed sessions with configured login steps;
  no cross-origin SSO or web-storage token transfer. Navigation redirects need an
  explicit follow step; XHR/subresource redirects and POST-preserving 307/308
  redirects are rejected. WebSockets, service workers and downloads are disabled.
  HTTP origin checks are not a worker/OS network sandbox. HTTP cookie snapshots
  are independent and do not enforce browser SameSite rules.
- **C#**: a project method's `out`/`ref` parameters and its return value share one summary; a ternary inside a larger expression is a value (only an assigned or returned one becomes branches); Razor brace matching does not parse markup text.
- **C/C++**: a write through a pointer that is not provably one local's address is a weak update; lambda captures are flow-insensitive over the enclosing function; a container is one value; constructors resolve only when the class has one; a call through `using` resolves only when no global function or library row of the same name is visible.

**Not planned**: more SAST languages (PHP, Go, Swift, Kotlin, Rust `unsafe`), and detecting AI-generated code (authorship does not change whether code is vulnerable; the guardrails cover the need).

## Licensing

Packs Apache-2.0, datasets CC-BY-4.0.
