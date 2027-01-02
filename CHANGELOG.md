# Changelog

All notable changes to Frame are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and Frame uses [semantic versioning](https://semver.org/). Each release's full notes are on the [releases page](https://github.com/lambdasec/frame/releases).

## [Unreleased]

## [1.6.4] - 2027-01-02

### Fixed

- **False positive: a tainted key through a nested Map/Set lookup.** The receiver-only-lookup precision from 1.6.2 (a `map.get(k)` returns the stored value, not the tainted key `k`) applied only when the lookup was assigned to a variable. When it was written directly in an expression -- `eval(m.get(req.query.k))`, a concatenation, or a template literal -- the key still reached the sink. The precision now holds wherever the lookup appears: the key is dropped from the result, the sink's data, and field-path collection alike. Unchanged: a tainted stored value still flows (`m.set('k', v)` then `m.get('k')`), a tainted key used directly at a sink still fires, and a lookup on an unproven receiver keeps default propagation.

## [1.6.3] - 2027-01-02

### Fixed

- **False positive: assignment in condition (CWE-480), a 1.6.2 regression.** The check flagged any `assignment_expression` anywhere in an `if` condition, so a deliberate assignment whose result is compared -- `if ((x = f()) == 0)`, and the `if (!p || (*p = 1) == 0)` idiom -- was reported as a likely `==` typo. It now flags only when the condition as a whole is an assignment (`if (x = y)`), which also leaves a parenthesized assignment (`if ((x = 5))`, the `-Wparentheses` intent signal) and an assignment passed as a call argument (`if (foo(x = 5))`) unflagged.

### Added

- **Recall: stored values propagate through Map and Set.** `map.set(k, v)` and `set.add(v)` now carry attacker data into a Map or Set that the type model proves, so a later receiver-only lookup (`map.get(k)`) or iteration reaches a sink. The Map/Set key-taint precision from 1.6.2 is unchanged: a tainted key with a constant value stays clean, and `.set`/`.add` on an unproven receiver is untouched.

## [1.6.2] - 2027-01-02

### Added

- **Interprocedural, cross-file C/C++ memory-safety.** Heap-lifetime summaries for a struct field freed in one function now compose across functions and files, so a double-free or use-after-free that spans a free in one place and a reallocation or teardown in another -- linked through a field on a long-lived context object -- is caught. It catches the libpng defect class where a field is freed and a may-longjmp allocation wrapper runs before the field is reset (the field dangles on the error exit and teardown double-frees it, CWE-415), and the matching field use-after-free on the error path (CWE-416). Exported-symbol and struct-field-type resolution across files back it.

### Changed

- **Generated build output is skipped by default.** A directory scan now skips `build`, `dist` and `out` when they hold generated output (a source map, `tsconfig.tsbuildinfo`, or `CMakeCache.txt`), mirroring the conditional virtualenv rule: a hand-written directory of that name is still scanned, and `--no-default-excludes` scans everything. Dependency (SCA) and infrastructure-as-code scans are unaffected.

### Fixed

- Seven false positives from real TypeScript and C/C++ runs, each with a regression test and a true-positive twin: a regex literal bound to a credential-named constant read as a hardcoded secret; `map.get(key)` tainting its result from the key rather than the stored value; a floating-point literal (`kPi * 0.5`) truncated to integer 0 and folded into a spurious divide-by-zero; a C++ declaration in a condition (`if (T* x = ...)`) reported as CWE-480; a `||` short-circuit guard not credited on a null-dereference fall-through; a loop-bound overrun detector applying a later loop's bound to an earlier loop that reuses the counter; and an out-parameter write and read in one statement (`f(&fd) && use(fd)`) reported as an uninitialized read.

## [1.6.1] - 2026-12-30

### Added

- **Sibling-view authorization check.** Missing function-level authorization (CWE-862) is also checked grouped by the record type a handler acts on: when a majority of the handlers on one model enforce a per-record ownership or membership check and one does not, that handler is named alongside the siblings that enforce it, so a single under-protected view stands apart from the program-wide results instead of being lost among them. "Protected on a type" is a per-record check (an ownership guard on a variable of that type, a caller-scoped selection of it, or a same-file helper the handler hands the record to), never the coarse authorization gate every sibling shares. The record type is read from the handler's own resource access, never from its name. Additive beside the program-wide check and deduped against it. See [docs/coverage.md](docs/coverage.md).

### Changed

- **`frame check-change` reports every new finding, tiering the invariant subset.** The before/after diff now covers the engine's own findings and the learned-invariant findings alike (previously invariant-sourced only), and tiers the invariant-sourced subset separately (`new_invariant_findings`, and "X from the engine, Y from a learned invariant" in the text output). When no invariant has enough evidence to learn, the engine's own checks still apply. Still experimental; writes no rule to the project and changes no ordinary scan.
- **C/C++ library mode and integer-conversion operand typing.** The scanner's library mode (off by default, so ordinary scans are unchanged) now extends to the C/C++ frontends: with it on, a function's parameters are treated as untrusted input, mirroring the JS/TS frontend. A cast in an arithmetic operand is typed so the integer overflow / underflow / truncation range checks see the operand's real type width.

### Fixed

- A bare handler name brought in by `from m import *` and registered via `url()` / `path()` is now recognized as a handler, and the program-wide authorization-consistency comparison excludes value-origin-only entry points (manager/queryset receivers), which are not request handlers and would otherwise tip the majority.

## [1.6.0] - 2026-12-29

### Added

- **C / C++ data invariants (`requires`).** A C or C++ pack can state a data rule the engine checks with no model, in four forms:
  - A **tag** rule: an operation on a value (`operation = "free"`, `subject = "pdata"`) is allowed only on paths that establish a comparison (`when = { var = "len", op = "lt", value = 0 }`). The engine records the path condition at each matching `free`, grounds the abstract `when` variable to the guard variable under the same object as the freed lvalue, and asks the solver whether the path establishes the condition. Adding `required = true` treats a missing check as the flaw rather than a warning, which expresses a **reference-count** rule (`free(buffer) only when refcount == 0, required`).
  - A **type-check-before-cast** rule: a call to an accessor (`operation = "call"`, `call = ["json_object_get_string"]`) is allowed only past a truthy predicate check on the same value (`when = { holds = "json_object_is_type" }`); a call the path never reaches past such a check is itself the flaw.
  - An **initialized-range** rule: an element read (`operation = "read"`, `subject = "data"`) is allowed only where the path bounds the index against a sibling field (`when = { op = "lt", bound = "length" }`); a read of a non-constant index the path does not bound is refuted.
  - A **lifetime** rule: a use-after-free through a reference, where one object holds a pointer into memory another owns (`operation = "lifetime"`, an `establish` call that makes a holder reference a referent and a `free` call for the referent, e.g. msgpack's unpacked object and its zone). Tracked path-sensitively during the walk: a read of the holder after the referent is freed, on a jointly-satisfiable path, is reported; a use before the free or on a mutually exclusive branch is silent.
  A path that proves the condition is silent, a feasible path that reaches the operation with the condition falsifiable is a `business_logic_flaw` with the entry's CWE at `solver-verified` (with the violating value as the witness), and a comparison whose guard variable the path never mentions is a warning. The recording is gated so a plain C scan never pays for it. This extends the invariants feature (previously `bound` / `guarded`, OO languages only) to C/C++ memory, lifetime, type-safety, and initialization rules. See [docs/ai.md](docs/ai.md#c--c-data-invariants-requires).
- **`frame learn-invariants` (experimental).** Propose C/C++ `requires` invariants from a codebase's own evidence, in three forms: a **tag** rule (`free(field) only when <sibling comparison>, required`), an **initialized-range** rule (an array indexed only when the index is bounded against a sibling field) and a **type-check-before-use** rule (an accessor called only past a predicate check on its argument). For each operation it proposes the guard a strong majority of the sites already follow; the rule is learned from the majority, never the one buggy site that motivates it (a candidate is kept only when at least `--min-sites` sites exist, a `--threshold` fraction follow the guard, and at least one does not), so the sites that break the kept rule are exactly what a scan with it flags. The lifetime form is not mined (a sequence rule, not a per-site guard a majority can vouch for). It writes a reviewable pack (`-o`) and never changes a scan on its own. With `--llm` the configured model also proposes rules, but each is held to the same majority-sites guard before it is kept, so a hallucinated rule the code does not bear out is rejected by the evidence rather than trusted. See [docs/usage.md](docs/usage.md#frame-learn-invariants-dir).

- **`frame check-change` (experimental).** Learn C/C++ data invariants from the state before a change, scan both states with them, and report a finding on the after state only when no matching finding existed before. A `requires` rule learned from a tree flags the minority of sites that break it -- including pre-existing ones a change did not touch, such as an internal helper that has always indexed without a local bound check. The change check removes that noise by construction: it learns from the before state, scans both, and reports (by the baseline fingerprint diff) only what the after state has that the before state did not. A guard a commit removes becomes a new finding; a stable violation is in both scans and drops out; a guard a commit adds is reported as a before-only finding that is now gone. Give the change as two git refs (`--base`, optional `--head` defaulting to the working tree) or two directories (`--before`/`--after`); it writes no rule to the project and changes no ordinary scan. See [docs/usage.md](docs/usage.md#frame-check-change-repo).

### Changed

- **`--reproduce-proofs` now attempts any suspected C memory finding, with the sanitizer as the sole oracle.** It previously drove the agent only for a solver finding whose triggering value was not a bare parameter. It now also attempts any structural or LLM-detected C finding whose CWE AddressSanitizer / UndefinedBehaviorSanitizer can observe (`frame/sil/proof_reproduce.py` `SANITIZER_OBSERVABLE_CWES`). These carry no witness, so the agent is asked to find an input that makes the sanitizer fault at the suspected line; confirmation is still the sanitizer's, never the model's, and the program must drive the finding's own function (resolved from the IR), not replicate the fault in `main`. The pass runs after the detection layer (so model findings are included) and before triage (so a reproduced finding is ground truth triage cannot drop). Purely additive and opt-in: it attaches evidence and never changes which findings exist, and a finding no sanitizer can observe is left to the other tiers.

### Fixed

- **C/C++ `requires` invariants now decide realistically guarded code.** Several verdict-engine faults, each one making a correctly guarded operation look unchecked (a false positive on clean code), are fixed; found by running `learn-invariants` and scans on injected-bug trees and their clean twins, not on the unit suite alone.
  - **A path of two or more facts no longer crashes the verdict.** The path condition was splatted into the binary `And` constructor (`And(*list)`), which raised `TypeError` on any path of two or more facts, so every realistically guarded site (nested guards, a copy equality, a short-circuit guard) silently became "unknown" and was never decided. The conjunction is now folded.
  - **A short-circuit `&&` guard protects a read in its right operand.** A read written in the condition (`i < len && arr[i]`) is reached only when the left operand holds; it was recorded with no guard and a bound rule flagged it on correct code. The read now carries the left conjunct(s) as short-circuit guards.
  - **A guard on a local copy of the field is followed, flow-sensitively.** `cur = s->len; if (cur < 0) free(s->pdata);` guards the free through a copy, and the save-old-length idiom (`curlen = JC_STRING(jso)->len; if (curlen < 0) free(...); JC_STRING(jso)->len = 0;`) reassigns both the local and the field later in the same function. The copy's `cur == s->len` equality is now added to the path condition **at the assignment**, gated to invariant recording, so the path machinery drops it exactly when the local or the field is overwritten -- the copy is live at the guarded free before the reassignment, even through a macro cast and even when the local is reassigned later. Adding an equality is monotonic (it can only let a guard be proved, never invent a violation), so it never creates a false positive; a stale copy at worst misses a bug. The solver (`EntailmentChecker.is_satisfiable`) discharges the verdict: `pc & NOT guard` is unsatisfiable (`curlen < 0 & curlen == field` entails `field < 0`) for the guarded free, satisfiable for the unguarded one.
  - **The guard is grounded under any equal path variable, not just the first.** A rule names a field abstractly (`len`); the engine now tries every path variable that trails that field -- the field read directly and a local copy of it -- and the site is a follower if the guard holds under any grounding, refuted only when every grounding is falsifiable on a feasible path. This prefers no false alarms over catching more: a site checked by a differently-named-but-valid variable (the old length under another name) is no longer reported.
  - **A function-like macro predicate is recognised.** A macro predicate (`json_is_string(j)`) is expanded before it reaches the path, so its name is gone; a `holds` rule naming a known function-like macro now treats a path that constrains the predicate's argument as checked, distinguishing the macro-guarded call from an unchecked one.
- **`frame learn-invariants` is decoupled from the target and counts source sites.** It no longer requires a local counterexample to propose a rule: a convention a strong majority of sites already follow is a real rule even when the tree it is learned from has no violation (the bug it catches may be in the code scanned later). That coupling made a rule learnable only on a tree that already contained a bug, and silent on the clean twin only by learning nothing; now a rule learned from clean code stays silent on clean code and flags the bug on the injected tree. The threshold is the abstain gate (weak support is not proposed). It also counts distinct source sites, not path visits (a single `free` line reached fourteen ways was counted as fourteen), so the majority reflects the code; a field guarded directly at one site and through a copy at another is learned from both. `learn-invariants` also gained `--config` / `--no-config` so `--llm` can read `[llm]` from a named config, and `--llm` now offers the model all three minable forms, not just the tag form.
- **No false `double_free` (CWE-415) for frees on mutually exclusive branches.** The engine treated the `freed` flag as unconditional across branches, so a free guarded by one condition was reported as a double free of a free guarded by a different, mutually exclusive condition (e.g. json-c `_json_object_set_string_len`, where the free under `len < 0` sets `len = 0` and so cannot reach the free under a later `len > curlen`). Both the path-sensitive translator detector and the separation-logic semantic analyzer are now guard-aware: the translator records each free's path facts and reports a repeat free only when the solver cannot prove the two jointly unsatisfiable (suppress-only), and the semantic analyzer forks each `if` branch from the common pre-branch heap and merges reaching paths so a region is freed past the join only when every reaching path freed it. Genuine sequential and conditional-then-unconditional double frees are still reported.
- **No false `return_stack_address` (CWE-562) for heap, static, or pointer lvalues.** Heap-returning constructors handing back `&obj->field`, the address of a `static` local, and `&ptr[i]` through a pointer were reported as dangling stack addresses. The address of an lvalue is now flagged only when the lvalue lives in an automatic local's own storage (a bare local, or by-value field/array-element chains reached from one); an arrow field (`&p->f`), a pointer dereference, indexing a pointer local (`&p[i]`), and a `static` local are no longer flagged, while `&local`, `&s.field`, `&arr[i]` and a returned local array still are.

## [1.5.6] - 2026-12-26

### Fixed

- **No false `path_traversal` on numeric division.** The engine detected a pathlib path-join (`base_path / name`) with a text match on `" / "` in the expression, so any Python division with tainted operands, such as `(pass5 - avg5) / avg5 * 100` computed from model outputs, was reported as a high-severity path traversal (CWE-22). The `/` operator is now treated as a path-join only when the top-level operator is `/` and the left operand is a real `pathlib.Path` (a `Path(...)` construction, a variable whose value origin is `pathlib.Path`, or a `/` chain rooted in one); plain numeric division is no longer a filesystem sink. A genuine `base_path / tainted` join is still reported.

## [1.5.5] - 2026-12-26

### Fixed

- **Valid SARIF for findings on an unindented line.** `frame scan --format sarif` wrote `region.startColumn: 0` for a finding whose source column is 0 (a module-level statement at the left margin, such as `client = OpenAI(api_key=...)`), which SARIF 2.1.0 requires to be at least 1; GitHub code scanning rejected the whole report. Frame stores columns 0-based internally and now rebases them to 1-based only at the SARIF boundary (an unindented line reports `startColumn 1`, a four-space-indented line `startColumn 5`); `startLine` is likewise floored at 1 across the code and IaC emitters. The JSON output is unchanged (its `column` stays 0-based).

## [1.5.4] - 2026-12-19

### Changed

- **Python taint recall: four engine improvements for web handlers.**
  - `str.format` now propagates taint from every argument, not just the template receiver, so `TEMPLATE.format(x, request_value)` carries the tainted value to its sink (a new variadic `ProcSpec` propagation option).
  - A returned body built from a **module-level string constant** is recognised as markup, so a reflected-XSS template kept as a module constant (`PAGE = "<html>…{}"`; `return PAGE.format(user)`) is no longer missed. A constant with no tag stays clean.
  - A body wrapped in a Flask **response constructor** (`return make_response(page)`, `return Response(page)`) is read as the returned body, so its markup is an HTML sink the same way a bare returned body is; a `jsonify`-wrapped body stays JSON, not HTML (pack-driven `response_body_calls`).
  - Django **template-backend compilation** via the registry (`engines["django"].from_string(user)`) is now a template-injection sink (CWE-1336), typed through the subscript; `html.escape` around the input does not clear the template kind (it is not an HTML sink).

### Added

- A **credential-named keyword argument bound to a string literal** (`connect(password="…")`) is reported as a hardcoded credential (CWE-259/798), the same as a credential-named assignment target. A value read from the environment or otherwise computed is not flagged, and an encoded value is never decoded or guessed.

## [1.5.3] - 2026-12-19

### Fixed

- `frame deps` and `frame inventory` no longer crash on a `package.json` whose `engines` is an array (the old npm form, e.g. `"engines": ["node >= 0.8"]`). The project runtime-pin reader added in 1.5.2 read `engines.node` whenever `engines` was present, so an array raised `AttributeError` and aborted the whole scan; it now reads `engines.node` only when `engines` is an object, and an array (which names no single version) is skipped, like any other non-exact pin.

## [1.5.2] - 2026-12-19

### Added

- **Project-pinned language runtimes.** A source `frame deps --vulns` (and `frame inventory`) now reads the Node.js version a project pins in its own files — `.nvmrc`, `.node-version`, the `nodejs` line of `.tool-versions`, `package.json` `engines.node`, and a Dockerfile `FROM node:<tag>` — and matches it against the runtime advisories, the way an image or `--rootfs` scan already does. Only an exact `MAJOR.MINOR.PATCH` version is matched; a range (`>=20`, a bare-major tag `node:22`, `lts/*`) names no single release, so it is reported, never guessed. A match is a `runtime-pin` dependency with an `upgrade-runtime-pin` plan (raise the pinned version).
- **Curated Node.js runtime advisories (`nodejs/supplement.json`).** The advisory build can carry Node.js advisories the security WG core index does not yet list — it lags the Node.js security-release blog by days, and a bug in the bundled V8 fixed by bumping V8 (e.g. CVE-2026-143945, a `JSON.parse` memory-corruption RCE fixed in Node.js 26.15.1) may never reach it. Each curated entry carries the Node.js blog URL as its evidence and states `vulnerable` / `patched` node-semver ranges, evaluated by the same range code as the WG entries; nothing is guessed.

## [1.5.1] - 2026-12-17

### Fixed

- The `scan` extra now caps `tree-sitter-c-sharp` below 0.25.0. Grammar 0.25.0 restructured C# deconstruction parsing (`var (a, b) = expr;`), which a fresh `pip install` would resolve and which broke C# deconstruction and preprocessor-arm detection. The pin is lossless (0.24.0 passes the full C# suite); the pre-commit hook and `requirements.txt` are pinned to match, and `tests/test_packaging.py` keeps the hook's grammar list equal to the extra.

### Changed

- The agent-trace recorder now writes the model name and the tool set sent to the model into each session header, and flattens list-shaped message content to a string so a trace round-trips cleanly (reasoning is kept out of the recorded request). Older traces without these keys still read and resume unchanged.

## [1.5.0] - 2026-12-16

### Added

- **Dynamic chain exploitation (`frame exploit --dynamic`).** Adaptive, model-in-the-loop exploitation against a live, authorized `--target`: the agent sends one HTTP request at a time, reads each response, and re-plans, so it discovers the deployment's real paths, parameter names and response fields at run time and composes a multi-step web chain (register, leak a token through an injectable read, reset, escalate, read the secret) a fixed script cannot. Success is decided by an external oracle, never the model's claim: `--success-check COMMAND` (exit 0) or `--success-contains STRING` (a marker in the latest response), re-checked after every step. On confirmation the ordered request sequence is recorded as a new `exploit_chain` finding (CWE-840), written to `--out-dir` as `dynamic-exploit.json` with Authorization headers and credential-shaped fields redacted; a single `--guidance` finding is re-emitted with its evidence raised. This is Frame's take, in the web and logic lane with a cheap model, on re-planning an exploit from live target feedback.
- **New top evidence rung `runtime-confirmed`.** The evidence ladder now ends `... solver-verified → exploit-confirmed → runtime-confirmed`: a multi-step chain confirmed against the running app, the only rung an external oracle (not Frame) decides. A confirmed `--dynamic` chain is recorded there, so a `frame scan` lead can be promoted from `data-flow` or `solver-verified` all the way to `runtime-confirmed` by actually running the chain. Findings gain a `chain` field (ordered HTTP steps: order, intent, method, URL, status, redacted request/response excerpts), serialized in the JSON and as a SARIF `threadFlow` with native `webRequest` / `webResponse`; `--fail-on-evidence runtime-confirmed` is accepted everywhere the evidence levels are. The development demonstration (a fixed script vs the adaptive agent against a target whose surface shape varies per boot, Haiku 5.5, loopback fixture) is in `benchmarks/pentesting/dynamic/`.

## [1.4.1] - 2026-12-10

### Added

- A runtime pentesting Python API (`frame.pentest`) that extends the session and authorization-comparison primitives across the testing lifecycle, all offline-reproducible with no model calls: authorization cases nominated from the engine's own handler facts (the engine never invents a URL or a private value), an authorization harness that authenticates named accounts once under one request budget, observable exploit replay with conservative fix retesting (a blocked replay is never called fixed), an attack-surface inventory that unions source routes, recorded traffic and OpenAPI definitions, managed runs with an origin allowlist and request, concurrency and time budgets, an out-of-band callback collector for blind findings, stateful workflow tests with a bounded concurrency burst and business-state invariants, and resumable campaigns that skip completed work, reopen hypotheses in changed files and never persist credentials. See [docs/usage.md](https://github.com/lambdasec/frame/blob/main/docs/usage.md#runtime-pentesting-api).

## [1.4.0] - 2026-12-05

### Added

- Request data in a MongoDB, Mongoose or MarsDB `$where` (and MongoDB's `$function` / `$accumulator`) is code injection (CWE-94): the server runs that string as JavaScript. Other keys of the same query stay NoSQL injection (CWE-943). Pack sink rules take `kind_by_key` for this.
- LLM detection also reads a file that calls, on a value Frame could not type, a method a built-in pack makes a sink (`models.sequelize.query(...)` in a file that never imports Sequelize). It only chooses what the model reads; a finding still needs the model and, for the higher tier, a sink Frame recognises.
- The Endor corpus harness scores only pool entries confirmed after review (`status: removed_on_review` keeps a removed entry and its evidence in the pool file), folds the CWE-943 family (SQL, LDAP, XPath, XQuery injection), and reports an exact-CWE reading with `--exact-cwe`. The benchmark was rerun with this release: Frame with its LLM layer reaches 0.71 recall at 0.85 precision, the symbolic core 0.55 / 0.59, Semgrep 0.55 / 0.47.

## [1.3.0] - 2026-12-04

### Added

- **Error disclosure (CWE-209).** An exception's text (Java `Throwable.getMessage` / `getLocalizedMessage`, C# `Exception.Message` / `StackTrace` / `ToString`) is reported where it reaches a response body or `HttpServletResponse.sendError`'s message, and nowhere else; it is never treated as attacker data.
- **Debugging code (CWE-489):** a stack trace printed with `printStackTrace()`. Any type a `catch` clause names is a Throwable, so the call is found whatever the exception type.
- A response header whose name is `Access-Control-Allow-Origin` and whose value is request data is CWE-942 (origin reflection), not header injection; the header name is a spec field (`kind_by_arg_literal`).
- Cipher transformations read through a `final` String field (`Cipher.getInstance(SPEC)`), and CBC with a padding scheme (`AES/CBC/PKCS5Padding`, a padding oracle without authentication) as a weak mode (CWE-327).
- Java field initializers that make a call run like code, so `PIN = new Random().nextInt(10000)` is weak randomness (CWE-338).
- Spring Security's `csrf().disable()` is reported by default (CWE-352), like any other explicit off switch; it no longer needs `engine.aggressive_detectors`.
- **Directory listing (CWE-548)** as a finding kind, with `serve-index` (`app.use(serveIndex(dir))`) as its first sink, and MarsDB queries as NoSQL sinks (`javascript/marsdb`, `javascript/serve-index` packs).
- Java directory scans read every project class's declared method return types and supertypes first, so `var c = ds.getConnection()` on a project `DataSource` is a `java.sql.Connection` and its SQL sinks match.
- The Endor Labs corpus harness scans each application as a project, judges every finding (Claude Haiku 5.5 through the Messages API, `rejudge.py`), reports unjudged and uncertain findings beside each precision figure, scores with and without a repository's `exclude_paths` (`--exclude-paths`), and records each run's provenance and token use. The benchmark was redone with this release; see the report.

### Fixed

- Java and C# `try` blocks whose body always returns or throws: their `catch` handlers were never lowered. The body now starts in a node of its own and each handler is entered from before and after it.
- A call written inside a Java array index (`SECRETS[new Random().nextInt(n)]`) was not analysed, so a weak-random pick from a constant list was missed.
- Sequelize instances made by a factory function or bound by a typed setter parameter (`setSequelize(seq: Sequelize)`) have their value origin, so their query sinks match.
- A regex with no metacharacters matched in full pins the value to that literal and guards it like an equality test.
- Name-based secret checks skip bundled third-party JavaScript, including libraries recognised by their first call (Ace's `ace.define`); provider token formats are still checked everywhere.
- "pin" and "pin code" destinations must be unpredictable (CWE-338).

### Fixed

- An agent session on a small-context model could outgrow the window: compaction was sized in characters only, and code, JSON and grep output run at about 2.4 characters a token, so a 150,000-character budget passed a 64K-token window before it fired. When the model's context window is known (`llm.context_window`, or 0 to read it from the endpoint's `GET /models`), the session is now measured in tokens from the last call's `prompt_tokens` and compacted at 70% of the window less the reply's `agent_max_tokens`, down to half of that. Without a known window the character budget applies as before; the Messages API path is unchanged.

## [1.2.1] - 2026-11-27

### Fixed

- `frame exploit --deps` ran every finding through the Python runner, so a JavaScript/TypeScript, Java or C# finding could not reproduce from the CLI. The runner, and the `--check-fixed` run, now follow the language of the call site's file; a C/C++ finding is skipped (`--confirm-proofs` covers those), and `--out-dir` writes a Python reproduction as a pytest and any other as its confirmed driver.

### Documentation

- The README, the docs and examples indexes, and the roadmap describe the business-logic hunt, invariants as data and `frame query`; four examples that were unlisted are listed; the framework pack count is 121; a C proof is confirmed only by a sanitizer report, as the code does.

## [1.2.0] - 2026-11-24

### Added

- **Invariants as data.** `[[invariant]]` pack entries (Python, JavaScript/TypeScript, Java, C#) state an application rule the engine checks on every scan with no model: `bound` (a model field stays within `min`/`max`) and `guarded` (a write, or a call, only happens behind a check matching `guarded_by`), optionally scoped to a function. A refuted entry is a `business_logic_flaw` finding at `solver-verified`, an undecided one a scan warning, and a full scan warns about entries that met no write (`invariants.stale` in the JSON). `frame scan --hunt ... --save-invariants PATH` writes the entries a hunt's engine-backed findings state, so what an agent found once is enforced in CI. A scan with no invariant pack pays nothing for it. See `examples/business-logic`.
- **Reproductions for every Java and C# sink.** `frame exploit --deps` could only spy a sink the project takes as an injected interface. A sink the project calls directly (`Runtime.exec`, `Process.Start`, a constructor, a concrete library class such as SnakeYAML's `Yaml`) is now spied at its call site: in the runner's temporary copy, each argument of the flagged call is wrapped in a function that returns it unchanged, records the marker and stops before the sink runs. Nothing is instrumented at run time and nothing is downloaded, so it works on any JDK or .NET SDK. New exemplars `java-taint-cmdi`, `java-sca-yaml-load` and `csharp-taint-process-start`.
- **Race protections the engine understands** (`check atomic_write`, corroborating `race`): protections written as data (MongoDB update operators, Prisma's atomic number operations) or SQL text (`UPDATE ... SET n = n - 1`, a WHERE that re-checks the column, `SELECT ... FOR UPDATE`, `ON CONFLICT DO NOTHING`); SQLAlchemy, Sequelize, pymongo and Mongoose entries; version columns (JPA `@Version`, EF Core concurrency tokens configured by attribute or in code, Mongoose `optimisticConcurrency`); compare-and-set writes and claims (a conditional write the code branches on, which only one request wins); check-then-act through the project's own functions, generated Prisma clients, typed service fields, reactive lambdas, entities tracked until `SaveChanges()` / `commit()`, and a project's fluent query builders.
- **Attempt limits the engine understands** (`check attempt_limit`, corroborating `bruteforce`): `[[rate_limit]]` pack entries for Python, JavaScript/TypeScript, Java and C# (decorators, route middleware, attempt-spending calls, application-wide limiters, exemptions), ASP.NET Identity's lockout (`lockoutOnFailure: true`, `AccessFailedAsync`), limiters and credential checks written in a branch condition (`if (bucket.tryConsume(1))`), and lockouts the application keeps in stored data (a failure counter every path to the credential check is refused on).

### Changed

- **A language family over the cross-file limit is analysed in groups.** A scan with more files of one family than `--cross-file-limit` (default 2,000) used to analyse each file alone. It now analyses groups of files that import one another, each group as a full scan would, with a warning naming the groups (`scope.partitioned`, `scope.groups`). Imports between groups do not resolve.

### Fixed

- **A fix is proved only by a run that ran.** `frame exploit --deps --check-fixed` reported a fixed copy that did not compile, or a driver that could not import or call the entry point, as a verified fix. The fixed code must now run under the driver and no longer reach the sink.
- **Java and C# findings name their sink call.** A sink from a spec (SnakeYAML's `Yaml.load`) left `sink_call` empty in the JSON, so a reproduction could not be built from the scan; it now names the call.

## [1.1.12] - 2026-11-22

### Fixed

- **A cross-file scan no longer crashes when the authorization-soundness check fires during the project's fixpoint.** The fixpoint translates procedures before the per-program tables are set up, so a project with an unsound grant helper called from another file stopped with an `AttributeError` (wger).
- **The business-logic hunt's `bruteforce` class finds credential checks behind the application's own helpers.** A login handler that verifies a password through up to three project functions (`password_ok` -> `_verify` -> `check_password_hash`), or through a call written inside a condition (`if (!settings.VerifyPassword(p))`), now counts as checking a credential; `CryptographicOperations` is known as a `System.Security.Cryptography` type. Duplicati's vulnerable login, never audited before, now ranks 4th.

## [1.1.11] - 2026-11-22

### Added

- **Frappe** (`python/frappe`): `@frappe.whitelist()` methods are entry points with their arguments as client data, DocType controller hooks (`validate`, `before_insert`, `on_update` ...) with the document's fields as client data, `frappe.form_dict` and `frappe.request` as request data, `frappe.db.sql` as a SQL sink, and document and database writes as data facts for the business-logic hunt. Frappe LMS's 102 whitelisted endpoints were invisible to Frame: its hunt planned no unit at all; now 155, with the vulnerable one ranked 4th.

### Fixed

- **JavaScript parameter kinds are worked out once per function.** Whether a parameter holds an array was decided again, from every caller's argument, each time a call on it was typed; in a large CMS (Apostrophe) that was a fifth of the scan.

- **The inter-procedural fixpoint settles on a function that calls itself with shifted parameters.** Apostrophe's passport-bridge has `return body(null, req, accessToken, refreshToken, profile)`: rebuilt from scratch on each visit, its summary cycled through which parameter reaches the return and was re-analysed over 2,000 times, spending the visit budget meant for the rest of the project. A summary that keeps changing is now joined with its previous value, so it only grows and settles; visits are also capped per procedure, and a path-condition join builds each formula's text once. Apostrophe's scan went from about 22 minutes (over an hour on some runs) to under 10.

## [1.1.10] - 2026-11-20

### Fixed

- **Cross-file analysis of large projects is no longer exponential.** Working out a receiver's class follows factory chains (`a = b.make()`, `b = c.build()`), and nothing remembered an answer, so a class was resolved again for every call naming it, through every factory on the way; a receiver of bundled code carrying thousands of type texts was walked whole for each call. Class and receiver answers are now kept for the index's lifetime (never one reached while the cycle guard cut a path short), and a receiver's check stops at the first text that settles it. SimplCommerce (810 C# files plus its bundled scripts) went from over three and a half hours unfinished to 8.5 minutes. Results are unchanged.

## [1.1.9] - 2026-11-20

### Added

- **Anthropic's Messages API, with prompt caching.** Frame speaks both wire formats: OpenAI-compatible chat completions (OpenRouter, OptiQ, vLLM, llama.cpp, MLX) and Anthropic's native Messages API, chosen automatically for `api.anthropic.com` (`[llm] api = "openai" | "anthropic" | "auto"`). On the Messages API every agent turn reads the conversation so far from cache: 84 to 87% of input tokens came from cache with Claude Haiku 5.5 across detection, triage, the hunt, `frame fix` and the reproduction agent, where Anthropic's OpenAI-compatible layer cached none (it does not support prompt caching). Thinking blocks are sent back unchanged across tool turns, strict JSON schemas become structured outputs, and the call log records cache reads and writes. Long agent conversations use the API's own compaction (`compact_20260112`, at a quarter of `[llm] agent_context_budget_chars` in tokens): Frame no longer rewrites the history there, which would invalidate earlier thinking blocks and the cached prefix.
- **An engine check for races.** `check atomic_write` (hunt agents and `frame query`) decides at a write of stored data whether two concurrent requests can both act on the same old value: proved when the write is atomic or a lock comes first, refuted when the function reads first and neither it nor a caller locks, checks a version or writes atomically, unknown otherwise. A refutation corroborates a `race` finding (`llm-verified`), and the `race` class ranks first the units whose functions read and then write stored data with no protection (before, hundreds of handlers that merely touch data tied, and ties sorted by name); a read the code branches on before the write (check-then-act) ranks highest: plane's vulnerable sign-up view moved from 613th to 197th of 1,084 units. What protects is pack data (`[[concurrency]]`, in the Django, TypeORM and JPA packs).

- **ORM writes in JavaScript/TypeScript, Java and C# are data facts.** TypeORM repository and entity-manager writes, Prisma model writes, Drizzle `insert` / `update` / `delete` (new `javascript/drizzle` pack, transactions included), JPA `EntityManager` and Hibernate `Session` writes, Spring Data repository writes (new `java/spring-data` pack) and EF Core `SaveChanges` / `Add` / `Update` / `Remove` mark the code as writing stored data, as Django's `save()` already did. The business-logic hunt plans its service-layer units and its `race` / `limits` / `workflow` / `replay` audits from these facts; before, a NestJS or Next.js service that wrote through an ORM was invisible to it. They are markers, never findings.
- **Calls named after the library type they come from.** A Java call on a project type is named after the library type that declares the method (`repo.save(c)` with `CouponRepository extends JpaRepository<...>` is `JpaRepository.save`), as C# already was across files; a C# call on a field of a `DbContext` subclass (`_db.SaveChanges()`) is `DbContext.SaveChanges`.
- **TypeScript types followed further.** A type alias of a library type (`type DB = MySql2Database<S> & { $client: Pool }`), in the same file or imported from another, types a value declared with it; and a project method declared to return a library type (`getRepository(...): Repository<E>`, `Promise<T>` read as T) types the calls on its result.

### Fixed

- **Agent compaction is rare and large on OpenAI-compatible endpoints.** Compacting rewrites history, which costs the endpoint's prefix cache (OptiQ, vLLM, llama.cpp and MLX cache by prefix too). Frame now elides the oldest tool results and then folds the oldest whole turns into a progress note on the task message, down to half the budget, and keeps the result only when it frees a tenth of it. With a small budget a run rewrote its history on 163 of 200 turns and overran the budget by more than twice; now 39, within the budget. Tool calls and their results still pair. Learned from OptiQ Code's measurements.
- **JavaScript translation is no longer quadratic in a file's size.** Typing a call asked whether each variable is ever reassigned by walking the whole enclosing function again; on a project's bundled scripts that took hours (a C# app with 810 source files did not finish in three). The names each subtree assigns are now collected once.
- **The hunt runs in the language the scan was asked for.** A directory scan moved `FrameScanner.language` to each file's language, so the hunt got the last file's: a Python app with a `#!/usr/bin/env node` script was hunted as JavaScript, its scouts laid out over the front end and its backend counted as one file.
- **Claude 5 models on Anthropic's OpenAI-compatible endpoint.** They reject any request carrying `temperature` (HTTP 400), so every LLM call failed and a hunt ended with no findings. The client now drops the field once the endpoint rejects it and remembers that for the endpoint and model; other endpoints still receive `[llm] temperature`.

## [1.1.8] - 2026-11-18

### Added

- **Malicious packages get malware advice.** OpenSSF's `MAL-` records and GitHub's CWE-506 advisories (a compromised release, a typosquat) are now labelled `malicious`, and the advice is no longer `no fixed version`: a package malicious in every release is to be removed, a malicious release pinned away from (the plan names the releases to avoid), and in both cases the credentials the installing machine could reach rotated. MAL-2026-20101 (agent-framework 1.26.1 and 1.26.2) is reported this way. RustSec's informational advisories are labelled too (`unmaintained`, `unsound`, `notice`), and an unmaintained crate's advice is to replace it. See `examples/malicious-packages`.
- **Python start-up hooks in installed environments.** `frame deps --rootfs` / `--image` list each `.pth` file whose lines Python executes at start-up, and `sitecustomize` / `usercustomize`, with the distribution that installed it (or none). A credential stealer that runs from a start-up hook is visible before any advisory exists.

## [1.1.7] - 2026-11-18

### Added

- **Language runtimes in images.** A JDK, Node.js, CPython, .NET or Ruby that an image installs from a tarball (`eclipse-temurin`, `node`, `python`, `ruby`, `mcr.microsoft.com/dotnet`) is in no package database, so Frame missed it. Each is now read from its own version file (a JDK's `release`, `node_version.h`, `patchlevel.h`, the shared framework's `deps.json`, `rbconfig.rb`) and matched against the runtime's own advisories: OpenJDK's vulnerability advisories (new `OpenJDK` table), the Node.js security WG's (`Node.js`), the Ruby advisory database's (`Ruby`), OSV's CPython records by release tag, and GitHub's advisories for the .NET runtime packs. `frame deps --image eclipse-temurin:17-jre --vulns` now reports CVE-2026-114938 ("Java4Shell"). A JDK on a release line OpenJDK no longer lists gets a note, an OpenJ9 JDK a warning. See `examples/container-runtimes`.
- **The last affected version in findings.** An advisory that names no fix but a last affected version (all of OpenJDK's) now says so: `no fixed version named; last affected 17.0.21.0.3`.

### Fixed

- **A CVE record's packages no longer change an advisory OSV already has.** In 1.1.6 the packages a CVE record names were merged with OSV's records of the same CVE, so where the two disagreed the wider range won (OWASP dependency-check 9.0.6 is fixed per GitHub's advisory and last affected per the CNA). They now only fill packages OSV does not file the CVE under. On today's OSV exports this adds 2,049 advisories across Maven, npm, Go, Packagist, crates.io, PyPI and NuGet, and changes no existing one.

## [1.1.6] - 2026-11-17

### Added

- **Business-logic hunting: `frame scan --hunt CLASSES`.** The hunt's pipeline (scouts, units, one agent per unit, a verdict on every member) now takes a flaw class: `authz` (the authorization hunt, unchanged), `limits` (a client number stored without its bound), `race`, `workflow`, `replay` and `bruteforce`, or `logic` for all of the business-logic classes (also `[hunt] classes`). Each class brings its own instructions and ranks units from the engine's facts, never from names. A business-logic finding is `llm-verified` only when an engine check the agent ran refuted the bound or the guard in that function, and the witness is in its description.
- **Bounds decided by the engine.** `check` has two new kinds, `lower_bound` and `upper_bound`, in the hunt and in `frame query` (`--var`, `--bound`). Z3 decides whether a number the caller chooses can be outside a bound on a feasible path to a line. Numbers are recognised from conversions (`int()`, `Number()`, `Integer.parseInt`, `int.Parse`...) and from handler parameters of a number type. A refutation names the value that gets through, including NaN past a guard written as a rejection (`if amount <= 0: abort()`). See `examples/business-logic`.

### Fixed

- **Views that extend a project base view in another file are handlers.** An entry point declared on a framework class (`extends`: Django REST framework's `APIView`, Django's `View`, ...) held only when the file's own classes reached it, so `class E(BaseAPIView)` with the project's `BaseAPIView(APIView)` in another file was not a handler, and nor was any view built on it (Plane: 141 handlers found, 767 now). The project step now resolves each class's bases across files (`ClassInfo.project_bases`) for Python, JavaScript and TypeScript.
- **Writes through a Django model or a REST framework serializer are recognised.** A project class whose base is a library class (a serializer built on `ModelSerializer` in another file) is an instance of that library class when called, so `serializer.save()` and `instance.save()` / `delete()` count as writes of stored data. The missing-authorization check (CWE-862) now compares the mutation endpoints written that way too.
- **`.tsx` files are parsed with the TSX grammar.** They were parsed with the plain TypeScript grammar, which reads JSX as type assertions and parse errors, so JSX in `.tsx` files was invisible to the analysis (JSX attribute sinks, what a component returns). The secret-format pass reads them the same way.
- **An agent reply cut off at the output limit is no longer read as its answer.** A reasoning model that spent its whole output budget thinking returned empty content, and the hunt took that as the agent finishing: a scout ended with nothing recorded and its area got no units. The loop now asks again, up to three times in a row. Streamed calls also record why generation stopped.
- **A rate-limited call waits what the endpoint asks.** A 429 or 503 with a `Retry-After` header is retried after that many seconds (or that date), up to 120 s and with up to a second of jitter, instead of on the client's own backoff: a per-minute limit counts refused requests too, so retrying inside the same minute used up the budget.
- **The agents' call log says why and when an attempt failed.** A call a retry rescued logged only its retry count, so an outage could not be told apart (DNS, refused connection, reset, timeout) or placed in time. Each call record now has its UTC start time (`at`) and a `failures` list (time, error, reason) of the attempts before it; a failed call's `detail` holds the reason.
- **The cross-file limit is per language.** A full scan over `--cross-file-limit` files (default 2000) analysed every file alone, so a Python backend beside a large TypeScript frontend lost its cross-file analysis (Plane: 616 Python files beside 3,505 JavaScript and TypeScript ones). Imports never cross from one language family to another, so only a family over the limit is now analysed file by file, with a warning naming it.
- **Business-logic units skip code no request reaches.** A file is reached when it holds an entry point (an engine handler, or a route the scouts found that is not browser code) or a reached file calls it, transitively. Before, any file another file called counted, so a client store that components call was audited as server code, and so was a store method the engine had no procedure for by name (`getRole = computedFn(...)`).
- **Packages a CVE record names are matched when OSV's record dropped them.** OSV's conversion of a CVE record can keep only the git commit range, losing the Maven, npm or PyPI packages the CNA listed: CVE-2026-90436 (Apache Axis 1.x, actively exploited through Confluence) was filed under the Axis repository alone, so no project depending on `axis:axis` was flagged. `frame kb build-advisories` now also reads CVE JSON 5 records (`cvelistV5`) and adds the registry packages their CNA names, with the versions it states as affected. Commit ranges still come only from OSV, so C/C++ matching is unchanged.
- **WAR and EAR files in an image are read.** Only `.jar` files were opened, so a web application deployed as a `.war` (Tomcat's `webapps/`) named none of its libraries. A `.war` or `.ear` is now read like a jar, through the `pom.properties` of the jars inside it.
- **unittest tests are test code wherever their TestCase comes from.** A `test_*` method that calls `self.assert...` is test code even when it inherits TestCase through a project base class in another file. `frappe.tests` is listed as a test framework.

## [1.1.5] - 2026-11-13

### Added

- **`frame query`: the engine as a query service for coding agents.** The tools Frame's authorization hunt gives its agents (`handlers`, `handler_facts`, `siblings`, `trace`, `callers`, `callees`, `guards`, `check`) now answer for any agent or script, with no model. Each answer carries the evidence it rests on, how names were resolved, its limits, the index it was computed over and the query time; call sites carry their line of code. `frame query DIR --serve` keeps the translated project in memory and rebuilds only when a source file changes; frame-mcp 0.3.0 exposes the tools as `engine_*` MCP tools over one such process per project.

### Changed

- **Faster directory scans in large checkouts.** The file walk no longer descends into excluded directories (`.venv`, `node_modules`, `.git`...) only to drop each file afterwards, and the JavaScript frontend indexes a file's identifiers once instead of re-walking the tree for every function (a bundled library was quadratic). Findings are unchanged.

## [1.1.4] - 2026-11-11

### Fixed

- **Findings lost when code was written another ordinary way** ([#9](https://github.com/lambdasec/frame/issues/9)). A Flask app that keeps its database connection on `flask.g` (the Flask docs' `get_db()` pattern) lost its SQL injection findings. An adversarial review of every frontend then found and fixed the same class of bug in Python, JavaScript/TypeScript, Java, C# and C/C++: chained and unpacking assignments, `try`/`except`/`finally` and `catch` bodies, compound assignment (`x += e` was lowered as `x = e` in Java and C#), ternaries, `switch`, `break`/`continue`/`goto`, struct and object fields, dict and list literals, comprehensions, lambdas, method references, library callbacks (`forEach`, `map`, `then`), `out`/`ref` arguments, Razor control flow, C macros and many more. Metamorphic tests now rewrite each vulnerable flow without changing its meaning and require the finding to survive, and lowering tripwires fail when data-carrying syntax is dropped.
- **Fewer false positives.** A same-file Java helper returning a constant no longer taints its result (OWASP BenchmarkJava, full suite: false positives 429 to 216, no true positive lost); constant dict keys (`', '.join(f'{k} = ?' for k in updates)`), numeric operators in JavaScript, numeric parsing in C#, and `sizeof` in C (was the constant 0) no longer produce findings.
- **Scanner robustness.** The Python frontend evaluated constant conditions with `eval`, so a scanned file containing `9**9**9` could stall the scan; it now uses a bounded evaluator.
- Package metadata: the licence is an SPDX expression (`license = "Apache-2.0"`), removing the setuptools deprecation warning.

### Added

- **Unhashed credential storage (CWE-522).** A password or generated token written to a database without a hash, MAC or KDF in between, read from the SQL the program writes.
- **Flask views' returned HTML is an XSS sink** when the response is sent as HTML.
- Replacer functions (`re.sub`, `String.replace`) and `map` callbacks carry what they return; path containment through `path.relative` / `os.path.relpath` is a guard.

### Changed

- C#: `while (true)` with no way out is reported as CWE-835, as in Java and C.

## [1.1.3] - 2026-11-06

### Added

- **Proof-carrying findings, across languages.** `frame exploit --deps` now reproduces code taint flows (SQL injection, command injection, XSS, path traversal, SSRF and the other source-to-sink injections) as well as dependency reachability, for Python, JavaScript/TypeScript, Java and C#. Java spies the sink interface with a core-JDK `java.lang.reflect.Proxy` (only a JDK needed); C# uses xUnit + Moq (the .NET SDK). Every reproduction counts only when the marker reaches the sink through the project's own code.
- **Fix-loop.** `frame exploit --deps --check-fixed DIR` re-runs a confirmed reproduction against a fixed copy of the project and verifies it no longer reaches the sink, so a proof of the vulnerability becomes a proof of the fix.
- **Reports for more platforms.** `frame scan -f markdown` (a pull-request comment or `$GITHUB_STEP_SUMMARY` report), `-f gitlab` (GitLab SAST report) and `-f sonar` (SonarQube generic issue import). SARIF results now carry code flows and proofs.
- **`frame diff OLD.json NEW.json`** reports which findings a change introduced, fixed or left unchanged, paired by fingerprint.
- **`--fail-on-evidence LEVEL`** breaks a build only on findings at or above an evidence level, for example only on what the solver proved.
- Reproduction exemplars for XSS and a JavaScript dependency, and a CI job that runs every cross-language reproduction on real toolchains.

### Fixed

- Findings JSON now includes `sink_call`, so `frame exploit --deps` can build a reproduction of a code taint finding from a scan's output. Before, taint reproductions only ran from the exemplars.

## [1.1.2] - 2026-11-06

### Fixed

- `frame scan --confirm-proofs` failed to compile every harness on GCC, because it passed the Clang-only `-fsanitize=implicit-conversion`. The sanitizer set is now probed per compiler.

## [1.1.1] - 2026-11-06

### Added

- **Proof-carrying findings.** `frame scan --confirm-proofs` (no model) runs C integer-overflow, signed-size, truncation and out-of-bounds findings with the solver's own inputs under AddressSanitizer and UndefinedBehaviorSanitizer, and raises a finding to `exploit-confirmed` on an observed fault; `--proof-tests-dir` keeps each confirmed test as a regression guard. `--reproduce-proofs` drives a seeded agent for inputs read from stdin or argv. `frame exploit --deps` turns `frame scan --sca` reachability into a pytest that drives the project to the vulnerable call.

### Fixed

- `sca-real`: a case skips instead of failing when the external package manager crashes in its own code.

## [1.1.0] - 2026-11-06

### Added

- **Broken access control hunting.** `frame scan --hunt-authz` runs an engine-directed agent for IDOR, missing authorization, privilege escalation and mass assignment: 22 of 30 on BAC-Bench (ABSENTIA 19, CodeQL and Semgrep 0).
- **Infrastructure as code.** Kubernetes (Pod Security Standards), Dockerfiles, Terraform (AWS, Azure, Google Cloud), CloudFormation and Helm, every policy decided with Z3 (`frame iac`, `frame scan --iac`).
- **Containers.** OS packages of Debian, Ubuntu, Alpine, RHEL/UBI, AlmaLinux, Rocky, Wolfi/Chainguard, openSUSE, SLES and Azure Linux, language packages in images, and modules compiled into Go and Rust binaries.
- **SCA.** Ruby, PHP, Dart and Elixir; Gradle build scripts without Gradle; Z3 upgrade planning; `--adapt` for code an upgrade breaks; licence policy; configuration mitigations; govulncheck reachability; backported npm fixes; vendored C/C++ libraries.
- **Secrets.** Provider key formats, opt-in live verification, and `frame history` across git history.
- **AI applications.** Prompt injection, model output and retrieved documents as taint, MCP tools and hidden instructions in tool metadata.

### Changed

- **One configuration.** Every setting lives in `.frame.toml` or `[tool.frame]`, resolved as flag, then environment variable, then file, then default. Environment variables drop from 33 to 9, and a retired one that is still set is warned about with its replacement.
- `frame exploit --max-steps` defaults to `llm.exploit_max_steps` (250, was 40), and `--model` now wins over `FRAME_LLM_MODEL` and the config file.

### Removed

- `FRAME_LLM_REPO_ROOT`: use `frame scan --root`.

## [1.0.0] - 2026-10-27

The first stable release: five languages (Python, JavaScript/TypeScript, Java, C# and C/C++), cross-file taint by default, 70+ framework packs, `--changed` / baselines / `frame verify` for CI and coding agents, the GitHub Action and pre-commit hook, the optional AI layer (detect, triage, exploit, fix), and the separation logic engine on Z3.

[Unreleased]: https://github.com/lambdasec/frame/compare/v1.4.1...HEAD
[1.4.1]: https://github.com/lambdasec/frame/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/lambdasec/frame/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/lambdasec/frame/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/lambdasec/frame/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/lambdasec/frame/compare/v1.1.12...v1.2.0
[1.1.12]: https://github.com/lambdasec/frame/compare/v1.1.11...v1.1.12
[1.1.11]: https://github.com/lambdasec/frame/compare/v1.1.10...v1.1.11
[1.1.10]: https://github.com/lambdasec/frame/compare/v1.1.9...v1.1.10
[1.1.9]: https://github.com/lambdasec/frame/compare/v1.1.8...v1.1.9
[1.1.8]: https://github.com/lambdasec/frame/compare/v1.1.7...v1.1.8
[1.1.7]: https://github.com/lambdasec/frame/compare/v1.1.6...v1.1.7
[1.1.6]: https://github.com/lambdasec/frame/compare/v1.1.5...v1.1.6
[1.1.5]: https://github.com/lambdasec/frame/compare/v1.1.4...v1.1.5
[1.1.4]: https://github.com/lambdasec/frame/compare/v1.1.3...v1.1.4
[1.1.3]: https://github.com/lambdasec/frame/compare/v1.1.2...v1.1.3
[1.1.2]: https://github.com/lambdasec/frame/compare/v1.1.1...v1.1.2
[1.1.1]: https://github.com/lambdasec/frame/compare/v1.1.0...v1.1.1
[1.1.0]: https://github.com/lambdasec/frame/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/lambdasec/frame/releases/tag/v1.0.0
