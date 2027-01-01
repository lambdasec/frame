# check-change / learn-invariants evaluation — results (W4)

Measured 2026-12-30, local, symbolic engine only (no LLM). Pre-registered manifest:
`manifest.toml` (labels locked before any run; no case reclassified after scoring).

## Corpus

28 reintroduction cases: 27 real bug-FIX commits from 5 **unseen** projects (c-ares,
libexpat, zlib, libpng, lua, mbedTLS — cJSON/libyaml/json-c/msgpack were used in
development and are excluded), plus 1 controlled synthetic case. Each real case takes a
real memory-safety fix commit and runs the change check in reverse (before = fixed, after
= parent), so the parent reintroduces the bug. Commits selected purely by what each commit
message states it fixes, never by whether Frame detects them.

## Headline: detection ceiling = 0/27 real bugs

The binding metric is the **detection ceiling**: does the symbolic engine flag the bug's
CWE in the *changed* code of the buggy state, before any diff? If not, no change-check mode
(invariant-only, or the W1 full-finding diff) can report it — there is no finding to diff.

| CWE class | detectable / cases |
|---|---|
| CWE-125 out-of-bounds read   | 0 / 4 |
| CWE-190 integer overflow     | 0 / 7 |
| CWE-415 double free          | 0 / 1 |
| CWE-416 use-after-free       | 0 / 4 |
| CWE-457 uninitialized value  | 0 / 7 (1/7 counting the synthetic control) |
| CWE-787 out-of-bounds write  | 0 / 5 |
| **real corpus total**        | **0 / 27** |

The controlled synthetic case (a removed scalar initializer, bug confined to one function)
IS detected, and there the W1 full-finding diff turns the miss into a catch. So the
mechanisms work; the corpus shows the engine never produces a finding to feed them.

## Why: the gap is interprocedural reasoning, not the diff or the invariant forms

Three distinct failure modes were observed; all reduce to detection reach:

1. **Not detected at all** (the overwhelming majority). The bugs are interprocedural:
   buffer/length arithmetic threaded through functions (c-ares `ares_buf`, mbedTLS ecjpake
   offsets), freed-then-read state across callbacks (c-ares inotify monitor; lua
   `luaV_finishset`), struct-field init across a call (c-ares `sconfig`), or bugs in large
   functions with gotos/macros (expat `xmlparse.c`). Frame's C memory-safety detectors
   (CWE-190/457/125/787/415/416) are intraprocedural and need localized evidence.
2. **Address escapes** (expat `xmlfile.c`): `int result;` looks local, but `&result` is
   passed to a callback that may not write it. Frame *soundly* declines to report an uninit
   once the address escapes — correct for precision, a miss here.
3. **Engine can't discriminate guarded from unguarded** (would apply where detection
   exists): if the engine flagged both the fixed and buggy versions, the finding is stable
   and the diff drops it. Not observed on the real corpus because nothing was detected, but
   it is the next wall after detection.

## Conclusion for the bar

The success bar (>= 50% catch on real unseen bugs; >= 5x the 1/11 baseline) is **not
reachable** through the planned W1 (full-finding diff), W2 (new invariant forms) or W3
(precision hardening). Those improve the check where the engine already fires (W1 is
validated and strictly better — see the synthetic case), but on real code the constraint is
that Frame's symbolic C analysis does not detect these interprocedural bugs at all. The
1/11 dev-eval baseline was itself near the engine's ceiling on those projects.

Removing the experimental label would require either:
- (A) a large uplift of Frame's core C memory-safety analysis to be **interprocedural**
  (heap/shape summaries, pointer and length tracking across calls, callback effect
  modeling) — a multi-phase engine program, with this corpus as its benchmark; or
- (B) repositioning check-change honestly as a detector of removed **intraprocedural**
  data-invariant guards (the conventions the engine can check locally), not a general
  reintroduced-bug detector — keep it experimental/narrowly scoped.

The LLM *detection* layer (off here) could lift recall, but that is not "the symbolic
engine finds the bugs itself" and is outside the stated goal.

## Harness notes

- A first ceiling metric matched the case CWE anywhere in the repo tree, which spuriously
  read zlib's overflow as detectable. Fixed: ceiling and catch are scoped to the commit's
  changed files. `--ceiling-only` scans only the changed files of the buggy state
  (C/C++ has no cross-file analysis, so this equals the whole-repo ceiling at a fraction of
  the cost); the default mode runs the full before/after check-change both ways.

---

## Re-measurement after A0+A1+A2 (2026-12-31)

Detection ceiling re-run with the shipping check-change engine behaviour (`library_mode`
on, whole-tree scan so the A0 `_project_c_types` cross-file type pre-pass runs). Scoring
unchanged: does the engine flag the bug's CWE in a CHANGED file of the buggy (parent) tree?

**In-scope real reintroduction detectable: 2/27** (was 0/27 at W4).

| CWE | class | detectable |
|---|---|---|
| CWE-190 | integer overflow | **2/7** (libpng rowbytes @arm/arm_init.c:197; lua string.packsize @lstrlib.c:543) |
| CWE-125 | OOB read | 0/4 |
| CWE-415 | double free | 0/1 |
| CWE-416 | use after free | 0/4 |
| CWE-457 | uninitialized | 0/6 |
| CWE-787 | OOB write | 0/5 |

A0+A1 moved CWE-190 from 0 to 2/7; A2 (scalar struct-field uninit) caught 0 of the 6 real
CWE-457 cases (they are heap/buffer-element uninit, not scalar struct fields -- out of A2's
scope). The misses are at the DETECTION level (the engine produces no finding of the bug's
CWE in the changed file), not at the change-check diff filter.

### Implication for the plan

The 50% bar (>=14/27) is ~7x the current 2/27, and the gap is spread across every class,
not concentrated where A3 (cross-file call summaries) or A4 (lifetime) alone would close it:
UAF/double-free (5 cases) need A4 lifetime modelling (not built); OOB read/write (9 cases)
need region/index reasoning that the current passes do not reach on these shapes; uninit (6)
need buffer-element definedness (an A2 extension, FP-risky); 5/7 overflow are still missed
(interprocedural size flow -- the A3 direction, but call summaries alone are unlikely to
reach them without the size reaching the sink). Closing the bar is a multi-class detection
program, not the two remaining planned phases. Surfaced to the operator for direction before
continuing to build.

---

## LLM-tier capability probe (2026-12-31)

With the symbolic engine at 2/27, we probed whether the **LLM detection layer** could lift
recall to the bar on its own. Transport was an OpenAI-compatible optillm proxy
(auto-routing cascade; model string `optillm`). This is a NON-reproducible cascade (the
provider varies per request), so these numbers are a capability probe, not a benchmark line;
and the 27 cases are now the TUNING set, so the real bar remains unseen bugs. Benign set: 10
non-security commits from the same projects; a "new false" is a memory-CWE finding that
appears in the `after` file and not the `before` file (the check-change delta).

| Pipeline | Recall | FP/benign | Bar (>=50% & <=0.1) |
|---|---|---|---|
| Static engine (A0+A1+A2) | 2/27 (7%) | controlled | fails recall |
| Frame shipped detector (DETECT_SYSTEM) + triage | 0/27 | 0.10 | fails recall |
| Aggressive free-form, 1 sample (CWE mention, no line) | 9/27 (33%) | 1.10 | fails both |
| Aggressive free-form, union K=4 (CWE mention, no line) | 16/27 (59%) | -- | recall only; findings not locatable |
| **Aggressive union K=4 + Frame triage (locatable findings)** | **5/27 (19%)** | **0.40** | **fails both** |

**Conclusion: the LLM tier (via this cascade) cannot clear the bar on this corpus.** There
is no setting of the knobs that clears both bars at once:

- The only config reaching the recall bar (union K=4 = 59%) counts a CWE *mentioned
  anywhere with no line number* as a catch, carries 1.10+/benign, and applies no precision
  control. BoN union does lift recall over a single sample (6/27 -> 9/27 -> 14/27 -> 16/27
  after 1..4 samples, saturating at K=4) because the cascade's per-request routing gives
  genuine sample diversity, but 11 cases are consistent misses on every sample (capability
  gaps, not sampling noise).
- Requiring **locatable** findings (a `(CWE, line)` pair -- what deployment and triage both
  need) and applying the real Frame triage (`triage_vulnerabilities`, json_schema,
  drop_threshold 0.75) drops recall to 5/27 and leaves FP at 0.40/benign. Triage can only
  subtract, so it cannot lift recall; it cut the pre-triage 1.10/benign to 0.40 (real work,
  ~3x) but not to 0.1, and it (plus the non-reproducible re-detection) also drops true
  positives.
- The only config meeting the precision bar (0.10/benign) is Frame's shipped conservative
  detector, at 0/27 recall.

So the lever for A-full recall is the static detection program (above), not the LLM tier.
The earlier 59% was optimistic by construction (a CWE mention with no location is not an
actionable finding). Probe scripts: `scratchpad/bon_union_probe.py` (recall),
`scratchpad/precision_half_probe.py` (locatable detect + triage, both sets).

---

## Static S1 deref-precursor: built and gated (2027-01-01)

The S1 deref/field overflow accumulator (`*value = *value*10 + digit`, `p->f = p->f OP
tainted`) is the first static lever from the refined plan (DESIGN-interprocedural.md). The
earlier S1 attempt was reverted because it fired CWE-190 on a guarded safe twin; the root
cause was that the C overflow-confirmation query did not assert the declared range of every
path-condition variable, so a guard discharged *through another variable*
(`*value > (UINT_MAX - digit)/10`) could not clear the candidate. Both halves are now built
in `frame/sil/translator.py`:

- **Deref operands flow through the overflow machinery.** `_operand_int_type` types a
  single-level pointer deref `*p` from the pointee type the frontend records under the
  pointer's name (`Procedure.param_types`); `_note_overflow_candidates` is called on Store
  instructions (C-gated) and recognizes `*p` with taint on the pointer base; `_var_range_facts`
  bounds `Var("*p")` by that pointee type. Reads facts from the syntax tree; no benchmark
  shape, no regex. A general C parse-accumulator idiom.
- **Precision-safe guard discharge.** `_exceeds_type_range` now asserts the declared-type
  range of EVERY variable in the path-condition query (new `_name_int_type` helper), so a
  guard expressed through another variable discharges the candidate. Sound by construction:
  asserting true declared-type facts only reduces satisfiability, never increases it. This
  also fixed a pre-existing false positive on guarded *local* accumulates.

Gate (scratchpad `deref/`, same-file shapes): BUG (`*value=*value*10+digit`, no guard) ->
CWE-190; mathematically-correct SAFE twin (`if (*value > (UINT_MAX - digit)/10) return -1;`)
-> clean; local BUG flagged, guarded local SAFE clean. +4 tests in
`tests/test_cwe190_detection.py` (27 pass). Full suite 8922 passed / 121 skipped / 0 failed;
`ruff` clean. No regression: libpng-rowbytes and lua-packsize show the same ceiling verdict
before and after the change on every `run.py` path exercised.

**Corpus number is unchanged (still 2/27).** The real mbedtls numeric-oid case stays
undetected because attacker taint does not *reach* the accumulate: the taint enters through a
caller in another file (C has same-file IPA and cross-file *type* resolution, but no
cross-file *taint*). The precursor is the detection-mechanism half -- proven to fire on the
same-file shape -- and it **unblocks** the numeric-oid case for when the A3 interprocedural /
cross-file taint work lands. It is a prerequisite, not the closer; the dependency is explicit.

---

## Re-measurement after A3.2/A3.3 + preproc_if, with a corrected harness (2027-01-01)

Two things changed since the deref-precursor note above: A3.3 landed cross-file C/C++ taint
(depth-1 capped), and a C-frontend fix made top-level `#if defined(FEATURE)` blocks analysable
(real files wrap their whole body in a feature guard, which tree-sitter parses as `preproc_if`,
not `preproc_ifdef`; without descending into it a file like mbedtls `x509_create.c` translated
to ZERO procedures). Measuring the effect surfaced a harness bug.

**Harness correction.** `run.py`'s `_scan_all` and `ceiling_only` built the scanner with the
DEFAULT `library_mode=False`, while the shipping `frame check-change` (`change_check.py`) and
the 2/27 ceiling above both scan with `library_mode=True`. The committed harness was therefore
measuring a different engine configuration than the product, reporting 1/28 detectable where
the real command reaches 5/27. Fixed: `_scan_all` now passes `library_mode=True` (matching
`change_check.py` exactly), and `ceiling_only` scans the whole buggy tree via `_scan_all`
instead of the changed files in isolation (the old per-file shortcut assumed C/C++ has no
cross-file analysis; A0 type resolution and A3.3 taint both need the other files present).

**Detection ceiling: 5/27** (was 2/27), CWE-190 **5/7**:

| CWE | class | detectable |
|---|---|---|
| CWE-190 | integer overflow | **5/7** (libpng-rowbytes, lua-packsize, zlib-zip64, mbedtls-numeric-oid, mbedtls-ecdhe-identity) |
| CWE-125 | OOB read | 0/4 |
| CWE-415 | double free | 0/1 |
| CWE-416 | use after free | 0/4 |
| CWE-457 | uninitialized | 0/6 |
| CWE-787 | OOB write | 0/5 |

The preproc_if fix is what made the mbedtls cases (numeric-oid, ecdhe-identity) detectable at
all: their feature-guarded files were previously invisible.

**But the full before/after check-change catch is 1/27** (libpng-rowbytes; +synthetic = 2/28).
The before/after diff, the mechanism that makes `library_mode` safe, cancels every finding that
is STABLE across the fixed and buggy trees. Four of the five ceiling-detectable CWE-190 cases
(zlib-zip64, lua-packsize, numeric-oid, ecdhe-identity) show `new=0`: their CWE-190 finding is
present in BOTH versions, so it is a coincidental-CWE false positive (the guarded-multiply
accumulator `*num *= 10` is flagged whether or not the guard is present, because the guard is a
path fact on a pointer deref the range query does not yet discharge), not a detection of the
reintroduced bug. Only libpng-rowbytes is a real reintroduced-bug catch.

**Honest implication.** The ceiling rising 2 -> 5 is real (more bug sites are now reached and
produce a finding of the right CWE), and the prerequisites it proves out (feature-guarded files
analysable, cross-file taint flowing) are necessary. But the reintroduced overflow sites still
are not isolated as NEW findings: the stable coincidental-CWE FPs dominate the ceiling, and the
real catch is unchanged at 1/27. Closing the gap needs the detection to land ON the reintroduced
site (so the diff sees it as new), which in turn needs the guard-on-deref range discharge (to
stop the stable multiply FP) and the size value actually reaching a sink. The 50% bar
(>=14/27 catches) remains a multi-class program, not one more fix.

---

## Guard-on-deref range discharge landed (2027-01-01)

The guard-on-deref discharge named above is now implemented (commit `3b03a45`). A C char
literal in a path guard (`**p >= '0' && **p <= '9'`) was lowered to a string-valued `Const`,
which the Z3 encoder rejects; `_feasibility_sat` swallowed the exception and kept the finding.
So the guarded-safe multiply `*num *= 10` (provably safe under `*num <= UINT_MAX/10`) was
reported whether or not the guard held. The fix converts a C char literal to its integer
ordinal in solver formulas, so the guard is now a real fact the range query can discharge.

**Corpus effect (full before/after diff, library_mode):**

| Metric | before `3b03a45` | after `3b03a45` |
|---|---|---|
| full-diff catch | 2/28 | **2/28** (unchanged) |
| ceiling CWE-190 | 5/7 | **4/7** |
| mbedtls-numeric-oid ceiling | detectable (stable FP) | **undetected** |

The numeric-oid stable coincidental-CWE FP at the guarded multiply is discharged: it is no
longer even ceiling-detectable. No catch regressed (still libpng-rowbytes `new=9` + synthetic
`new=1`), and because the discharge only ever removes a proven-safe finding it cannot add
findings on a benign commit, so the false-findings-per-benign-commit gate is safe by
construction. This is a precision win, not a new catch.

**The other half is not being pursued.** Catching the real overflow (the line-294 accumulate
`*num += **p - '0'`, split from the `*num *= 10` store) as a NEW finding would require carrying
the guard's bound THROUGH the intervening store via `*num_after == *num_before * 10` -- SSA-style
value tracking for a self-referential assignment, which `_assignment_fact` deliberately refuses
("no equational reading without SSA"). A naive candidate would fire in both trees (`new=0`, a
stable FP), not a catch. The sound version is a core change to the path-fact machinery (joins,
`_forget`, the fixpoint) with broad FP-regression risk against the SAST F1 (+/-0.5pt) and
benign-commit gates, for +1 to +2 catches (numeric-oid, possibly ecdhe-identity). Against the
>=14/27 bar that is disproportionate and gate-risking, so it is deferred: the 50% bar stays a
multi-class program.

---

## First CWE-415 double-free catch: libpng field-lifecycle, via project pack (2027-01-02)

The libpng double-free case (`libpng-double-free-png-struct-members`, CWE-415) is now a real
before/after change-check **catch**, model-free, through a project pack -- the first
double-free/UAF-class catch on the corpus (the class was 0/1 at every prior measurement). The
bug: a `png_struct` member is freed, then a may-longjmp allocation (`png_malloc` / `png_calloc`,
which call `png_error` -> longjmp on failure) runs before the member is reset, so the member
dangles on the error exit and teardown frees it again. The fix NULLs the member between the free
and the alloc; that is exactly the discriminator the change check keys on.

**Result (full before/after diff, library_mode, whole-tree):**

| Metric | value |
|---|---|
| libpng double-free | **CAUGHT** (`ceiling=detectable`, `full-diff=CAUGHT`, new=3; fixed tree clean) |
| FP gate, 10 benign libpng commits | **0 new false findings -> 0.000 / benign commit** (target <= 0.1) |
| full unit suite | 8953 passed, 121 skipped, 0 failed |

The catch depends on a shipped **project pack** (`benchmarks/packs/libpng.toml`: `png_malloc` /
`png_calloc` / `png_malloc_warn` allocate + `may_longjmp`, `png_free` frees argument 1,
`png_error` noreturn). Project API knowledge lives in a pack, never in the engine (per the
no-brittle-rules rule). The harness now applies a repo's project packs exactly as a real project
ships `.frame/packs`: `run.py` seeds them into `<materialized-tree>/.frame/packs/` so the standard
`FrameScanner.use_project_packs` auto-discovery picks them up -- no engine or scanner change. The
repo->pack mapping is the `[project_packs]` table in `manifest.toml`.

### What was broken, and the three fixes

The reduced-repro passed in the prior session but the real corpus pair did not, for three
distinct reasons found only by measuring the real before/after trees:

1. **Distinct-field frees read as a double-free** (`sl_semantic_analyzer` freed `args[0]`, not the
   `frees_arg` position). `png_free(ctx, ctx->a); png_free(ctx, ctx->b)` both marked `ctx` freed.
   Fixed with a new `c_facts.free_arg_positions()` accessor, consistent with the translator's
   `frees_arg` handling. This was producing false CWE-415 on the FIXED tree too (masking).
2. **The may-longjmp allocation is wrapped on real code** -- `(png_bytep)png_calloc(...)` (a cast)
   or `png_voidcast(type, png_calloc(...))` (a pngpriv.h macro, invisible to a single-file parse,
   so it reads as a call with the allocation nested in an argument). C2 only fired on a BARE
   may-longjmp right-hand side. Added `_exp_has_may_longjmp_call` to scan nested calls in both the
   assignment RHS (`_exec_assign`) and a wrapping call's arguments (`_exec_call`).
3. **Cross-file shadowing** -- in a whole-tree scan libpng's own `png_free` / `png_calloc`
   DEFINITIONS (pngmem.c) were resolved as project procedures and summarised, shadowing the pack's
   memory specs; a single-file `pngset.c` scan fired but the whole-tree scan did not. Fixed
   `_resolve_callee` so a C call whose pack spec states a memory contract (frees / allocates /
   may_longjmp) applies that spec at the call site instead of summarising the wrapper -- the same
   precedence pack source/sink/sanitizer rules already have over same-named project procedures.

Tests: +6 in `tests/test_c_interprocedural_lifecycle.py` (distinct-field and chained-reset
negatives; cast and voidcast-wrapper buggy/fixed pairs). All precision fixes are gated to the
pack's facts, so projects with no such pack are unaffected (the no-pack path is byte-identical
before/after these commits, and the broad unit suite is unchanged at 0 failures).

### Full-corpus re-measurement (2027-01-02)

All 27 in-scope reintroduction cases + the 10 benign cases were re-run with these fixes (every
corpus repo cloned). The double-free fix did not only land its target: the same field-lifecycle
machinery caught a SECOND real bug it was not written for.

**Full before/after catch: 4/28** (was 2/28 before this session), **0/10 benign false alarms**:

| case | CWE | verdict | new |
|---|---|---|---|
| libpng-double-free-png-struct-members | 415 | **CAUGHT** (new this session) | 3 |
| libpng-use-after-free-palette | 416 | **CAUGHT** (new this session, untargeted bonus) | 1 |
| libpng-integer-overflow-rowbytes | 190 | CAUGHT (pre-existing) | 9 |
| synthetic-uninit-guard-removed | 457 | CAUGHT (control) | 1 |
| benign x10 | -- | 0 false alarms each | 0 |

So this session added **two real catches** (CWE-415 double-free and CWE-416 use-after-free), both
in the lifetime family that was 0/5 before and is now 2/5. The palette UAF was caught by the same
`_may_longjmp_dangling_checks` + cross-file-precedence path: a `png_ptr` field freed, then read
on the error exit before reset. Detection ceiling rose 5/28 -> 7/28 (CWE-415 1/1, CWE-416 1/4).

**Honest scope.** The >=14/27 bar is still far off: the other classes are unmoved (CWE-125 OOB
read 0/4, CWE-787 OOB write 0/5, most CWE-190 and CWE-457 unchanged). This was a real but
single-family win -- the lifetime machinery now works and generalised within its family with zero
FP regression. The remaining gap is a multi-class detection program, as the earlier sections say.
