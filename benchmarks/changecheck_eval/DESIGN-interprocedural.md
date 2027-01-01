# Design: interprocedural C/C++ memory-safety analysis (path A)

Goal: lift Frame's C memory-safety detection ceiling from 0/27 on the unseen corpus toward
the >= 50% bar, so `check-change` / `learn-invariants` can be made non-experimental. The
engine finds the bugs itself (symbolic, SL/Z3 core); an LLM may only propose invariant
rules, never substitute for detection. All changes generic — no library or benchmark names
in engine logic (CLAUDE.md).

## Why the ceiling is 0/27 (recap, measured)

The memory-safety verdicts live in `translator.py` and are INTRAPROCEDURAL:
- CWE-190/191 `_note_overflow_candidates` + `_confirm_path_candidates` (Z3 range on local operands)
- CWE-457 `_maybe_uninitialized` (ghost fact `x#uninit`, local reaching-defs)
- CWE-125/787 `_region_of` + `_out_of_bounds_checks` / `_tainted_index_checks` (local regions)
- CWE-415/416 the SL heap analyzers (`analyzers/sl_memory_analyzer.py`, `sl_semantic_analyzer.py`)

They do not consume summaries of what a CALLEE does to a pointer/length/allocation. Every
corpus bug crosses a call boundary (a length computed in a helper, a buffer filled by a
callback, a pointer freed in one function and read in another), so each verdict either never
fires or conservatively backs off (e.g. `&x` escaping to a callee havocs `x#uninit`).

## What already exists to build on

- The per-file **IPA fixpoint** (`run_ipa_fixpoint`, `_ENTRY_TAINT_LANGUAGES` includes c/cpp)
  already computes `ReturnSummary` and propagates some cross-call facts:
  `_apply_filled_buffers` (`param_fields[p][""]`), `_apply_filled_fields`,
  `_argument_field_leaves`. This is the seam to carry memory-safety summaries.
- `analyzers/function_summary.py` — existing function-summary scaffold.
- `analyzers/interprocedural_analyzer.py` (class lifecycle) and the SL heap analyzers — the
  seam for interprocedural free/alloc.
- The Z3 path-fact machinery (`_advance_path_facts`, `_path_fact_fixpoint`, the
  `EntailmentChecker` satisfiability calls) — unchanged; it consumes whatever facts we add.

Scope note: CLAUDE.md states there is NO cross-FILE C/C++ analysis. Phase target is
per-file interprocedural (across a file's own call graph). Which corpus cases are single-file
vs genuinely cross-file is the first thing Phase 1 validates; cross-file C is a later,
separate decision.

## Compositional summary (the one new object)

Extend the callee summary (on `ReturnSummary` or a parallel `MemSummary`) with symbolic,
SOUND-leaning memory-safety facts, each keyed by parameter or return:
- `writes_out[param]`: NONE | MAY | MUST  — does the callee write `*param` / `param->f` on
  no / some / every path (for CWE-457).
- `return_range`: the symbolic range of the return as a relation over argument ranges, or
  "attacker-influenced / unbounded" (for CWE-190/191).
- `size_param[param]`: the callee uses `param` as an allocation/copy SIZE (a `requires`
  relation the caller must establish) (for CWE-190 / CWE-787).
- `return_region`: the region+bound a returned pointer points into; `param_bound[param]`:
  a bound the callee assumes on a pointer param (for CWE-125/787).
- `frees[param|field]`, `invalidates[param]` (realloc), `returns_interior_of[param]`:
  lifetime effects (for CWE-415/416).

Computed in the existing fixpoint (callees before callers; recursion handled by the
fixpoint's widening). Applied at each call site by the matching verdict, through the solver,
so a fact only ever lets the solver prove/refute — never invents a finding. Incomplete
summaries keep the current conservative (silent) behaviour, preserving the measured
0-benign-FP property.

## Phases (each independently shippable + measured on the 27-case corpus)

**Phase 0 — W1 + harness (validated, ready).** Full-finding change diff + drop the
no-invariants early-return in `change_check.py`; tier invariant findings separately. Makes
every later detection gain visible to check-change. Already proven on the synthetic case.

**Phase 1 — `writes_out` summaries -> CWE-457 (7 cases).** A callee that does not MUST-write
`*p` no longer clears the caller's `p#uninit`; a read after such a call on a not-written path
is flagged. Extends `_apply_filled_buffers` / `_maybe_uninitialized`. First validates
single-file reach on expat `xmlfile.c result`, c-ares `sconfig`, lua `lastpc`, libpng
`trans_alpha`.

**Phase 2 — `return_range` / `size_param` -> CWE-190/191 (7 cases).** Propagate operand
ranges across calls so `_note_overflow_candidates` / `_confirm_path_candidates` can confirm an
overflow whose operands or size cross a call (c-ares, zlib minizip, libpng rowbytes, lua
packsize, mbedTLS OID / ECDHE).

**Phase 3 — `return_region` / `param_bound` / `size_param` -> CWE-125/787 (9 cases).** Lift
`_region_of` and the OOB checks with interprocedural region/bound facts (libpng quantize /
scaled, lua strcmp / checkoption / format, mbedTLS ecjpake offsets, zlib inflateReset).

**Phase 4 — lifetime summaries -> CWE-415/416 (5 cases).** `frees` / `invalidates` /
`returns_interior_of` integrated with the SL heap analyzers, generalising the lifetime
`requires` form to free-through-callback and realloc-invalidation (c-ares inotify callback,
lua `luaV_finishset`, libpng palette / struct-members, mbedTLS buffer-resize).

## Discipline per phase (non-negotiable)
1. Measure catch-rate on that phase's corpus classes (`run.py`), before/after.
2. Re-run the curated SAST guardrail: F1 within +/- 0.5 pt (no detection regression).
3. Measure benign-commit FP rate: keep newly-introduced false findings at <= the bar.
4. Every fact sound-leaning: report only on solver confirmation; silent where summaries are
   incomplete. The 0-benign-FP property is a release gate, not an afterthought.
5. All on the branch; no commit/push/release without the operator's OK.

## Phase 1 investigation findings (2026-12-30, measured before building)

Classified the two largest corpus classes by the specific analysis each real bug needs,
by reading every fix diff and buggy function body. The designed phases do NOT match the
corpus shapes.

### Uninitialized (CWE-457) — `writes_out` catches 0/6

| case | real shape | why `writes_out` misses it |
|---|---|---|
| expat-end | local pointer, intraprocedural | not interprocedural; undetected for another reason (function size / parse) |
| expat-idattindex | struct field written in fn A, read in fn B | needs interprocedural STRUCT-FIELD definedness |
| expat-xmlfile result | local scalar, `&result` escapes via a struct field (`args.retPtr = &result`), written through a FUNCTION-POINTER callback two calls deep | needs escape + callback effect reasoning |
| libpng-trans-alpha | heap buffer `malloc(256)`, only `num_trans` bytes written, tail read later | needs partial heap-buffer (spatial range) definedness |
| lua-lastpc | struct field `ci->lastpc` | needs field definedness |
| c-ares-sconfig | struct-ptr param, fields not zeroed, caller reuses across loop iterations | needs field definedness + caller-reuse |

The uninit corpus is dominated by struct/heap FIELD definedness and partial-buffer init -
heap-model analyses, not the local-scalar `writes_out` summary. Current code marks a local
initialised the moment `&x` is taken (`_addr_taken_vars`), so the escape cases are invisible.

### Integer overflow (CWE-190) — the arithmetic is local, two concrete blockers

Measured: a tainted `uint32_t w; w * 4` IS flagged CWE-190 by the existing
`_note_overflow_candidates` + `_confirm_path_candidates` (type width modelled, Z3 confirms).
So the machinery works. It misses the real cases for two reasons:

1. **Operands are not tainted.** These are library functions with no entry point; the
   attacker source is the public API, usually in another file. Frame requires real attacker
   data in an operand (its precision stance), so nothing fires. Lever: interprocedural /
   cross-file taint to the operand, OR a change-check-specific "assume exported/entry params
   untrusted" mode (see below).
2. **The frontend drops the operand cast.** The libpng fix is `row_width * 4` ->
   `(size_t)row_width * 4` (a widening cast that makes the multiply 64-bit and removes the
   32-bit overflow). The C frontend lowers BOTH to identical IR `w * 4` (`cast_expression`
   -> inner value, c_frontend.py:2640), so Frame flags both the same and the change-check
   diff CANCELS the finding (present before and after). Fixing this means preserving
   integer-WIDTH casts on arithmetic operands through the frontend - a load-bearing change
   (dozens of translator sites assume casts are stripped), medium regression risk.

The other overflow cases need more: `size_t`/`uLong`/`png_uint_32` width modelling, pointer
deref / struct-field operands, and understanding library check idioms (`luaL_argcheck`).

### The one genuinely new, change-check-specific lever

The before/after diff CANCELS any finding present in both states. So a higher-recall,
lower-precision detection mode - e.g. "assume the analysed function's exported/entry
parameters are untrusted" so library operands become tainted - is viable IN CHANGE-CHECK
without the usual false-positive cost: stable false positives appear in both states and
cancel; only a NEWLY-introduced overflow survives the diff. This reframes a possible
**Path A-lite**: a change-check-only aggressive taint mode + operand-cast preservation,
targeting the overflow/OOB classes, leaning on the diff for precision - materially smaller
than full interprocedural+heap analysis. It still REQUIRES the cast-preservation fix (or
buggy==fixed IR cancels), and it does nothing for the field/heap-definedness uninit class.

### Revised recommendation

There is no small first increment that catches a cluster of real cases: even the most
tractable one (libpng-rowbytes) needs two independent non-trivial changes. The classes each
need a different substantial capability. The operator's decision is now three-way:
- **A (full):** commit to the multi-capability interprocedural + heap-definedness + type
  modelling program (weeks, FP risk at each step), this corpus as benchmark.
- **A-lite:** change-check-specific aggressive taint mode + operand-cast preservation,
  overflow/OOB focus, diff-for-precision. Smaller; leaves the uninit class.
- **B:** reposition the commands honestly as removed-intraprocedural-guard detectors, keep
  experimental.

## A-lite build results (2026-12-30, built + measured)

Built the two A-lite components, both tested, lint-clean, full suite green (8899 passed),
no regressions. All local/uncommitted.

- **Component 1 - cast-aware overflow width** (`c_frontend._arith_operand` + `_int_cast_type`;
  `translator._operand_int_type`, `_note_overflow_candidates`): an explicit widening cast on
  an arithmetic operand is now kept in the IR (only in operand position, so no other analysis
  sees a new `ExpCast`) and the overflow check reads its width. `(size_t)w * 4` is a 64-bit
  multiply (clean); `w * 4` a 32-bit one (flagged). This is a genuine, sound precision fix -
  a widening cast does prevent the overflow - and it is what lets a change-check diff
  distinguish a fix that only adds the cast (otherwise both states flag and it cancels).
  Pinned by `test_widening_cast_on_an_operand_clears_the_overflow`.
- **Component 2 - `library_mode` for C/C++** (`c_frontend.taint_function_params`,
  scanner wiring, change-check turns it on): treats a function's parameters as untrusted, so
  library code with no entry point gets a taint source. Off by default (scans/benchmarks
  unchanged). Pinned by `test_library_mode_taints_parameters`.

Measured on the real libpng-rowbytes case (the most tractable overflow): change-check now
produces 26 findings in each state and the diff cancels all of them to **0 net new** - the
diff-cancellation the whole approach relies on works. But the actual reintroduced overflow
is NOT caught, because `png_uint_32 row_width` is a typedef and Frame resolves no typedef at
all (not even same-file), so no overflow candidate is created in either state. Every real
overflow case is blocked by a further gap on top of components 1+2: library typedefs
(png_uint_32, uLong - libpng's is cross-file in pngconf.h), `size_t` (excluded by design),
or a deref operand (`*num * 10`, mbedtls). Several need cross-file C type resolution, which
Frame does not do and which is A-full territory, not A-lite.

**Net:** components 1+2 are real, sound engine improvements that make change-check catch
overflow bugs whose operands have RECOGNISED types (`int`, `unsigned`, `uintN_t`) - a real
subset, worth keeping - but they catch 0 of THIS corpus, because the corpus uses library
typedefs / size_t / derefs. A-lite as scoped does not clear the bar on this corpus; the
binding constraint is still cross-file C type resolution + type modelling (A-full).

## Open questions to resolve before Phase 1 code
- Per-file reach: for each corpus case, is the bug's call chain within one file? (Spot-check
  shows expat `xmlfile.c` and c-ares `ares_update_servers.c` are single-file; confirm the
  rest.) Cases needing cross-file C are deferred and reported as such.
- Recursion / fixpoint cost: memory summaries widen like the taint summaries; bound the
  visit budget as the IPA fixpoint already does (`IPAState.incomplete`).
- Realistic bar: if Phases 1-3 land but Phase 4 is intractable, the achievable catch-rate may
  be the 190/457/125/787 classes only (~18/27). Report honestly; the operator may reset the
  bar to the reachable classes.

---

# Revised phase plan (A-full, operator-approved 2026-12-30)

The operator chose A-full: build interprocedural + heap/field-definedness + cross-file C
type analysis, dropping the "no cross-file C/C++" rule, no time limit, same >=50% bar on the
same pre-registered 27-case corpus, FP and SAST F1 measured at every phase, labels off only
when met. Local branch `feat/interprocedural-c-memory-safety`; no commit/push/release without
the operator's go; the CLAUDE.md "no cross-file C/C++" edit is confirmed with the operator
in-session before it is made (not on a peer relay).

The phases below supersede the original Phase 0-4 sketch: they are ordered by the MEASURED
binding constraints (the A-lite results showed the #1 blocker is cross-file type resolution,
not the summary objects), and each is independently built, tested and measured on the corpus.

## Phase A0 - cross-file C/C++ type & constant resolution (foundation)

The measured #1 blocker: every real overflow case uses a library typedef (png_uint_32, uLong)
or a width Frame does not model, so `_note_overflow_candidates` creates NO candidate in either
state and the change-check diff has nothing to work with. Region/bound and negativity checks
have the same gap.

Build a project-wide C/C++ type table, on the existing `_project_c_escapers` pattern
(scanner collects across all C/C++ files, hands each frontend `fe.project_types`):
- `typedefs`: name -> resolved base (chase `typedef unsigned int png_uint_32;` chains down to
  an INT_TYPES name or a known platform type), read from every project header with tree-sitter.
- `int_macros`: `#define NAME <int const>` -> value (generalises the current limits.h `_int_macros`).
- `struct_fields`: struct/union name -> {field: type} (feeds A2 field-definedness and A3 regions).

Consumed by: `c_frontend._int_cast_type` and the scalar/element type recorders, and
`translator._operand_int_type` / `may_be_negative` / `_region_of`, so a typedef or macro
resolves to a modelled width. Sound and additive: it only lets an existing check see a real
type it already would have modelled if written out. Measure: curated SAST F1 unchanged (no new
findings expected, additive type info); confirm png_uint_32/uLong resolve on the corpus;
catch-rate may still be 0 alone (needs the summaries) but the overflow class is now reachable.

## Phase A1 - per-file interprocedural memory-safety summaries (MemSummary)

Add one compositional summary object, computed in the existing IPA fixpoint (callees before
callers, widening for recursion), applied at each call site THROUGH THE SOLVER so a fact only
ever lets the solver prove/refute, never invents a finding; incomplete summaries stay silent
(preserves the measured 0-benign-FP property). Keyed by parameter/return:
- `writes_out[param]`: NONE|MAY|MUST write `*param`/`param->f` (CWE-457).
- `return_range`, `size_param[param]`: return/arg range relations, size uses (CWE-190/191).
- `return_region`, `param_bound[param]`: region+bound of returned/param pointers (CWE-125/787).
Within one file first. Measure: catch on the single-file-reachable overflow/OOB/uninit cases.

## Phase A2 - heap/struct FIELD definedness -> CWE-457 (7 cases)

The uninit corpus is dominated by struct-field and partial-heap-buffer definedness, not local
scalars (Phase-1 investigation above). Extend the `x#uninit` ghost-fact machinery to struct
fields (`s.f#uninit`, feasible-path read check) and to partial heap buffers (only `n` of `cap`
bytes written). Uses A0 struct_fields + A1 writes_out. Measure: CWE-457 class.

## Phase A3 - cross-file call summaries (the architectural change)

Extend the IPA fixpoint to resolve callee MemSummaries across files for C/C++: a lightweight C
ProjectContext over the file's `#include` graph (header+source pairing by path, no macro
soup), so a length computed in another file, a buffer filled by a callback defined elsewhere,
or a free in another translation unit reaches. This is where "no cross-file C/C++" is dropped.
Highest regression risk: measure full curated SAST F1 (+/-0.5), benign-commit FP, and scan
cost, as a release gate. Measure: the cross-file overflow/OOB/uninit cases.

## Phase A4 - lifetime summaries across callbacks/realloc -> CWE-415/416 (5 cases)

`frees[param|field]`, `invalidates[param]` (realloc), `returns_interior_of[param]` integrated
with the SL heap analyzers, generalising the lifetime `requires` form to free-through-callback
and realloc-invalidation. Measure: CWE-415/416 class.

## Discipline (every phase, non-negotiable)
1. Catch-rate on the phase's corpus classes (`run.py`), before/after.
2. Curated SAST guardrail: F1 within +/-0.5 pt (no detection regression).
3. Benign-commit FP rate: newly-introduced false findings <= the bar.
4. Sound-leaning: report only on solver confirmation; silent where summaries are incomplete.
5. All local; no commit/push/release without the operator's OK; CLAUDE.md no-cross-file edit
   confirmed with the operator in-session before it is made.

## Realistic-bar note
If A0-A3 land but A4 (lifetime/UAF) is intractable, the reachable classes are
190/457/125/787 (~22/27); report the measured number honestly and let the operator decide.

## Phase A0 build + measured result (2026-12-30)

Built: `frame/sil/c_type_table.py` (project-wide integer typedefs, int macros, struct fields,
read from the tree-sitter tree); scanner `_project_c_types` pre-pass (mirrors `_project_c_escapers`)
handed to the C/C++ frontends; `Program.int_typedefs` / `Program.struct_fields`; frontend
`_build_type_table` + typedef-aware `_int_cast_type`; translator `_resolve_int_name` resolving a
declared type through the typedef map in `_declared_int_type`, `_operand_int_type` (cast) and
`_signed_ranges`. Also fixed a reuse bug: a C/C++ frontend reused across files (or built before
the pre-pass) now has its project escapers/types refreshed per file in `scan_file`.

MEASURED:
- SAST F1 guardrail: curated SAST 1308 cases TP=471 FP=105 FN=193 P=81.77 R=70.93 F1=75.97 --
  byte-identical to the 1.6.0 baseline (TP=471 FP=105 FN=193 F1=76.0), every division unchanged.
  A0 is additive and library-mode-gated, so ordinary scans do not change. Gate PASS (within +/-0.5).
- Full suite: 8908 passed, 121 skipped, 0 failures (3 new A0 tests). Ruff clean.
- Mechanism: `png_uint_32` -> `unsigned int` resolves (same-file and cross-file header->source);
  a typedef-typed operand overflow fires in library mode and the widening-cast fix clears it.
- Real corpus (libpng-rowbytes, the most tractable overflow): A0 now types `row_width`
  (`png_uint_32`), but the second operand `row_info->channels` is a struct-field deref that
  `_operand_int_type` does not type yet, so check-change still reports no new finding. 0 catch
  standalone, as the plan expected: A0 is the foundation; the struct-field-deref operand typing
  (using the `struct_fields` table A0 now builds) is the first A1 task.

## Phase A1 progress (2026-12-30) -- increment 1: struct-field-deref operand typing

Built the first A1 increment: a struct-field-deref operand (`row_info->channels`) is now typed
for the overflow/range checks by resolving the receiver variable's struct type (param/scalar/
element type), looking the field up in `Program.struct_fields`, and resolving it to a modelled
int width. Added struct-alias collection to c_type_table (`png_row_infop` -> `png_row_info`,
pointer typedefs included) + `resolve_struct_key`, `Program.struct_aliases`, and
`translator._field_access_int_type` / `_var_decl_type`. Verified on the exact libpng-rowbytes
shape (a controlled replica): the buggy `row_width * row_info->channels` is flagged in library
mode, the `(size_t)` widening-cast fix clears it, ordinary scans unchanged.

Robustness bug found + fixed while running the REAL libpng tree: `learn-invariants` built an
invariant id from real field/variable names (`p->len`) containing characters the pack schema
rejects, which aborted the whole check-change (PackError). Added `invariant_mine._slug` and
applied it to every mined id and to LLM-proposed ids; pinned by a test. This is exactly the
kind of crash-on-real-code that must be gone before the label comes off.

Measured: full suite 8910 passed, ruff clean. SAST F1 (A1) and the real libpng-rowbytes
check-change (full tree, library mode, headers in the type pre-pass) are being measured.

### Phase A1 measured result (2026-12-30)

REAL corpus catch (not a controlled replica): ran the shipping `frame check-change` on the full
libpng trees for `libpng-integer-overflow-rowbytes` (fix c0ba09ec -> parent ef378794, the bug
reintroduced). Result: `pngrtran.c:2364 CWE-190 integer_overflow` is flagged as a NEWLY
INTRODUCED finding -- the exact rowbytes overflow (`row_info->rowbytes = row_width *
row_info->channels`), caught by the symbolic engine with no LLM. The W4 eval had this case at
0/undetected. A0 (cross-file typedef/struct type resolution over the whole tree) + A1 (struct-
field-deref operand typing) together lift the overflow class to a real catch.

- 11 newly-introduced findings, all CWE-190 (the fix commit added the `(size_t)` cast in 11
  spots; the parent lacks them all -- every one a legitimate reintroduced overflow).
- Precision: the field-operand range fact (channels bounded to its `unsigned char` type)
  removed a spurious CWE-191 underflow on the unsigned product, while a genuine `int - unsigned`
  underflow still fires. Findings 12 -> 11.
- Guardrails: SAST F1 = 75.97% (byte-identical to baseline, 0 regression); full suite 8911
  passed; ruff clean.
- Two crash-on-real-code robustness bugs found and fixed while running libpng (both would have
  aborted check-change on real code): invalid mined pack ids (`_slug`), and mined candidates not
  schema-validated before the learned pack is loaded (`_schema_valid`).

Note on corpus scoring: the pre-registered harness `run.py::_scan_all` scans without library
mode, which does NOT match the shipping `frame check-change` (it turns library mode on). So the
full 27-case corpus number must be re-measured with the real command (or `_scan_all` fixed to
set library_mode=True). That re-measurement (re-clone the 6 projects, run the real command per
case) is the next measurement step.

## Phase A2 design (2026-12-30): struct/heap field definedness -> CWE-457

Today struct fields are untracked for CWE-457 by design: `_uninit_aggregate_locals` excludes any
local used as a field-access base, and `_collect_value_reads` treats a field read as a non-read,
to avoid false positives on addressable storage. A2 adds per-FIELD definedness, reusing the exact
ghost-fact machinery that already works for scalars (`x#uninit == 1`, cleared by a write, reported
only when `pc & ghost == 1` is satisfiable after the path-fact fixpoint).

Why it is possible now: A0/A1 give `Program.struct_fields` + `struct_aliases`, so for a locally
declared struct of a known type we can enumerate its SCALAR fields and track each as `s.f#uninit`.

FP-safety rules (precision-first, to hold SAST F1 within 0.5pt and <=1 FP / 10 benign commits):
- Seed `s.f#uninit == 1` only for a local struct declared WITHOUT an initializer, and only for
  fields whose type resolves to a modelled scalar (int/pointer) -- never nested aggregates/arrays.
- Clear `s.f#uninit` on: a write to `s.f`; whole-struct init (`s = ...`, brace/designated init,
  `memset(&s,...)`); the address of `s` or `s.f` taken (`&s`, `&s.f`); `s` (or `&s`) passed to any
  call (may fill through a pointer); an unknown field write. Fail OPEN (clear) on any doubt.
- Nominate a field-read candidate `s.f` only when `s` is such a tracked local and the read is a
  value read of the field (not its address, not as a call out-arg).
- Report only on solver confirmation (`_maybe_uninitialized` on the field ghost), after the
  dedicated path-fact fixpoint, exactly as the scalar case.

Measure: controlled positive/negative pairs (declared-then-read vs declared-then-written-then-read,
each-branch-writes join, memset-cleared, address-escaped); SAST F1 neutrality; then the corpus
re-measure (real `frame check-change`) after A2, per the operator's methodology (the 27 are a
tuning set; the final score uses a fresh unseen bug set whose fix diffs are not inspected here).

## Phase A3 architecture + plan (2026-12-30): cross-file C/C++ call summaries

Decision: a C-SPECIFIC cross-file summary pass (architecture B), NOT integration into the
ProjectContext/ProjectIndex machinery (architecture A). Rationale: C/C++ has no module system --
resolution is by global linker symbol, not imports -- and the existing cross-file C features
already use C-specific project pre-passes (`_project_c_types`, `_project_c_escapers`) outside
ProjectContext. Flipping `language_family` to return "c" would activate the other languages'
cross-file grouping/partition path for C prematurely and destabilise it. Architecture B keeps C
isolated and reuses the within-file IPA summary machinery that `_ENTRY_TAINT_LANGUAGES` already
runs for c/cpp.

Increments:
- A3.1 (foundation): a project-wide C symbol index -- each non-`static` function definition's
  symbol -> (file, procedure), built from the frontends' trees (like c_type_table.collect). A
  `static` function is file-local; a symbol defined in two project files is ambiguous and
  resolves to nothing (never guess). `#include` edges for `--changed` closure.
- A3.2 (summary computation): a project pre-pass translates each C/C++ file once and records per
  exported function the memory-safety summary the within-file IPA already computes -- ReturnSummary
  (which params reach the return, sanitized for which kinds; returns a constant/safe value),
  param_fields (fields left tainted on a pointer parameter), filled buffers (a buffer parameter
  left tainted), and the field-definedness effect (A2) on pointer parameters. Keyed by symbol.
- A3.3 (application): the within-file C IPA, at a call to a function not defined in the current
  file, resolves the symbol through the index and applies the summary -- the same
  `_apply_return_summary` / `_apply_filled_buffers` / `_apply_filled_fields` paths used within a
  file, so no new taint logic, only cross-file RESOLUTION.

FP-safety: resolve only a uniquely-defined non-static symbol; apply only summaries the within-file
IPA already trusts; fail-open (an unresolved or ambiguous symbol keeps today's default
argument->result propagation). Gate each increment on SAST F1 within 0.5pt and the benign-FP
check, then the full corpus re-measure with the real check-change command. CLAUDE.md's cross-file
line is revised at A3.3 (when the fixpoint actually follows calls into another file).

## Diagnostic sizing of the 25 misses (2026-12-31, buggy code only, no fix diffs)

Read the BUGGY parent-tree functions of 6 representative misses to classify each as
"detectable-but-not-propagated" (an interprocedural/plumbing gap A3/A4 reach) vs
"pattern-not-modeled" (needs new analysis). Only the detection target was read; no fix
diff was inspected.

- **lua luaV_finishset (CWE-416 UAF)**: `t` is saved (`h = hvalue(t)`) then used after a GC
  step / metamethod call that can free it. A GC-reentrancy UAF, not malloc/free. A4's
  within-function malloc/free lifetime does NOT reach it. PATTERN-NOT-MODELED (hard).
- **c-ares inotify (CWE-416 UAF)**: `ares_event_configchg_free` calls `ares_free(configchg)`;
  a later event callback reads `configchg->inotify_fd`. Needs (a) custom-free modelling
  (`ares_free`, expressible as a C pack `[[function]] frees` entry) AND (b) free->use across
  separate event-loop callbacks (not a direct call chain). The interprocedural/event-driven
  separation is beyond within-function SL lifetime. MOSTLY NOT-MODELED (hard).
- **lua checkoption (CWE-125 OOB read)**: `memcmp(conv, option, oplen)` reads `oplen` bytes of
  `conv`, an unbounded `const char *` parameter, past its NUL. Frame's regions need a concrete
  bound (fixed array / allocator size); a `char *` string param has none. Needs SYMBOLIC
  string-length bounds for pointer params. REGION EXTENSION (medium-hard, FP-risky).
- **lua lastpc (CWE-457 uninit)**: `lastpc` is a PARAMETER of `luaG_symbexec`; the uninit
  originates in the caller (`int pc = lua_currentpc(func)` then `symbexec(p, pc, ...)`), i.e.
  flows through a helper return into the call. Frame's CWE-457 is within-function. Needs
  INTERPROCEDURAL uninit summaries (the A3 direction). DETECTABLE-BUT-NOT-PROPAGATED (medium).
- **lua string.packsize (CWE-190)**: DETECTED. mbedtls numeric-oid (CWE-190): a
  parse-loop accumulation overflow; likely reachable with interprocedural size + operand
  typing. DETECTABLE-BUT-NOT-PROPAGATED (medium).

### Honest estimate

Two cross-cutting needs dominate the misses: (1) interprocedural flow (uninit into a call,
size into a sink, index into an access) -- the A3 direction, which would help a subset of
overflow/uninit/OOB; (2) semantic/custom resource lifetime (GC reentrancy, event-loop
callbacks, custom allocators) for the UAF/double-free class -- far beyond A4's malloc/free
lifetime and the least tractable statically. A full A3 + A4 + char*-region + buffer-uninit
program plausibly reaches single digits (~6-10/27), NOT 14/27: the 5 UAF/DF cases are
semantic/event-driven and largely intractable with pure static SL, and several OOB need
FP-risky symbolic string bounds. The 50% no-LLM bar on THIS corpus looks unlikely to be met
with tractable static work. Surfaced to the operator.

## Refined plan (2026-12-31): tractable static subset + LLM tier for semantic classes

Operator decisions: build the tractable static subset AND use the reap model (M4) as an
LLM tier where it helps (the semantic UAF / event-driven / FP-risky OOB cases static cannot
reach). Frame's verification-driven split stands: the engine reports verified findings; the
LLM layer (`llm_detect`, engine-verified where possible) is its own tier, never merged.

Static levers (verifiable, gated on SAST F1 +-0.5 and benign FP each step):
- **S1 deref/field overflow accumulators (CWE-190)**: extend `_note_overflow_candidates` so
  `*p = *p OP tainted` and `p->f = p->f OP tainted` are candidates when the pointee/field
  type is a scalar int, confirmed by the existing `_confirm_path_candidates` satisfiability
  check. Target: mbedtls numeric-oid (`oid_parse_number`'s `*value = *value*10 + digit`) and
  likely other parse-accumulator overflows. Not benchmark-shaped: a general C idiom.
- **S2 interprocedural uninit (CWE-457)**: a value that may be uninitialized flowing through a
  helper return / into a call (lua lastpc: `pc = lua_currentpc(func)` then `symbexec(p, pc)`).
  Needs an uninit dimension on the C IPA summary. Medium, FP-gated.
- **S3 char*-region OOB (CWE-125)**: symbolic string-length bound for an unbounded `const
  char *` parameter read by `memcmp`/`memcpy` with a length past its NUL (lua checkoption).
  FP-risky; gate hard, ship only if SAST holds.

LLM tier (reap model on M4, `llm_detect`): evaluate reach on the semantic classes the static
engine cannot verify -- GC-reentrancy UAF (lua finishset), event-driven free->use (c-ares
inotify), and any OOB/uninit S1-S3 do not reach. Measure LLM catch separately; a finding the
engine can verify is still verified, the rest stay `llm_detect`. Needs the reap-model endpoint
(base_url + model; key via env).

## S1 attempt result (2026-12-31): detectable but FP-entangled, reverted

Built S1 (deref/field overflow accumulators): the deref accumulator `*value = *value*10 + digit`
is lowered as a STORE (not an Assign), so `_note_overflow_candidates` never saw it. Extended it
to Store instructions, typed a deref operand via the pointee type the frontend records under the
pointer's name, and treated `*p` as attacker data when p is a tainted pointer. It CAUGHT the
mbedtls numeric-oid overflow idiom.

But it also (a) fired CWE-190 on a GUARDED safe twin (`if (*value > UINT_MAX/10) return;` before
the multiply) and (b) added a spurious CWE-191 underflow on the unsigned `*`. Root cause: the C
path-condition machinery does not track facts about DEREF VALUES (`*p`) through a loop -- the
guard `*value <= UINT_MAX/10` is not recorded as a path fact, and the loop back-edge leaves the
deref operand effectively unconstrained at confirmation (the range facts are correct in isolation
-- `_exceeds_type_range(parts, [])` is unsat -- but the real loop pc frees the operand). So S1
flags guarded code: it fails the benign-FP gate and is NOT gate-ready. Reverted (translator back
to the A2 commit; SAST unchanged).

Refined dependency: S1 (and S3 char*-region OOB, which has the same shape) REQUIRE a precursor --
**deref-value path facts**: record guards and assignments on `*p` / `p->f` values in the C
path-condition fixpoint (`_c_equality_fact` / `_feasibility_guard` / `_advance_path_facts` over
deref operands), so a guard discharges the candidate and a loop back-edge does not spuriously free
it. That precursor is the real lever and would also lift the png-style field cases. It is a
focused SL/path-fact sub-project, not a quick edit. The plain-scalar overflow path (today's 2/7)
is unaffected and stays shipped.

## Deref-precursor gate + sharpened question (2026-12-31)

Operator direction: LLM-first (reap model on M4) with the static precursor built in parallel.
LLM track blocked on the reap endpoint (base_url + model + env var for the key); asked.

Static gate established (scratchpad `deref/`): the mbedtls numeric-oid idiom
`*value = *value*10 + digit` as BUG (no guard) and a MATHEMATICALLY CORRECT safe twin
(`if (*value > (UINT_MAX - digit)/10) return -1;`). Reverted-engine baseline: BOTH clean
(Store never examined for overflow). Target after precursor+S1: BUG -> CWE-190, SAFE clean,
SAST F1 +-0.5 and the C suite unchanged.

Sharpened finding: with a correct guard the precursor reduces to ONE question -- does the
deref guard fact `*value <= (UINT_MAX - digit)/10` reach the overflow-confirmation pc? If yes,
the solver discharges SAFE (`*value*10+digit <= UINT_MAX` is entailed) and BUG fires (no such
fact). So S1's earlier "FP on a safe twin" likely used an INSUFFICIENT guard
(`*value > UINT_MAX/10`, off by the remainder), i.e. that twin was not actually safe. The real
build work is plumbing: (1) `_exp_to_formula` already renders `*value` as `Var("*value")`, so a
deref guard is representable; (2) a Store `*p = ...` must FORGET facts naming `*p`/`p->f`
(today `_advance_path_facts`'s drop set keys on base names and the `.`-field rule, neither of
which matches the `"*value"`/`"value->f"` spelling), else a stale deref fact survives a write;
(3) confirm, via instrumentation on the real IR, that the guard's false-edge fact survives the
loop back-edge into the confirmation fixpoint (`_path_fact_fixpoint`). Build test-first against
the gate above; this is the next static step.

## S1 deref-precursor shipped (2027-01-01)

Built and committed (local, branch only). `_operand_int_type` types a single-level deref `*p`
from the pointee type; `_note_overflow_candidates` runs on Store instructions and recognizes a
deref operand with taint on the pointer base; `_var_range_facts` bounds `Var("*p")`. The
precision fix turned out to be the (3) question above answered cleanly: `_exceeds_type_range`
now asserts the declared-type range of EVERY path-condition variable, so a guard expressed
through another variable discharges the candidate -- sound by construction (true facts only
reduce satisfiability). This cleared the SAFE twin and the BUG fired; it also fixed a
pre-existing FP on guarded LOCAL accumulates. +4 tests, full suite green, no regression. The
corpus number stays 2/27: the real numeric-oid overflow needs attacker taint to REACH the
accumulate, which enters through a caller in another file -- the A3 cross-file-taint direction.

## A3.2 exported-symbol index wired into the scanner (2027-01-01)

Behaviour-neutral, like A3.1. The scanner's new `_project_c_symbols` pre-pass (parse-only,
beside `_project_c_types` / `_project_c_escapers`) builds the project-wide exported-function
index with `c_type_table.collect_defined_functions` + `exported_symbols`, keyed by `str(path)`
(the same file key `scan_file` gives each translator and `ProcRef` uses). It reaches each C/C++
program as `program.exported_symbols` (recorded in `_build_type_table`, mirroring
`struct_fields`), handed to the frontend as `project_exports` at both frontend-creation sites.
Nothing reads it yet. +2 tests (static helper file-local, prototype not a definition, ambiguous
symbol dropped); full suite 8928 passed, ruff clean; no finding changes.

Architectural note confirmed while wiring: `run_ipa_fixpoint(translators, ipa)` ALREADY takes a
dict of several translators sharing one `IPAState`, and summaries are keyed by
`ProcRef=(file_key, proc_name)`. So the cross-file summary MACHINERY mostly exists; A3.2's
"summary computation" collapses to this index (symbol -> the file key whose
`return_summaries[(key, symbol)]` holds the summary). A3.3 is therefore the real lever: run the
shared-`IPAState` fixpoint across the C/C++ translators of a group and extend the C
`_resolve_callee` to resolve a call to a function not defined in the current file through
`program.exported_symbols`, applying the existing `_apply_return_summary` /
`_apply_filled_buffers` / `_apply_filled_fields` paths (no new taint logic, only cross-file
RESOLUTION). That is a BEHAVIOUR change and must be gated hard: SAST F1 +-0.5, the benign-FP
check, and the full-corpus re-measure with the real `frame check-change` command, fail-open on
any unresolved or ambiguous symbol. It is also where CLAUDE.md's "C has no cross-file taint"
line is revised. Next step, on explicit operator go.

## A3.3 built, measured, and cleared the gate with a depth-1 cap (2027-01-01)

Built the cross-file C/C++ lever test-first: a `_CCrossFile` group sharing one `IPAState`
across a directory scan's C/C++ translators, `_resolve_callee` resolving a call to a function
defined non-static in one other file through `program.exported_symbols` (fail-open on
absent/static/ambiguous/self/spec'd), the reporting pass reusing the group's summarised
translator. A RED->GREEN unit test confirms the mechanism: an attacker source in `driver.c`
flowing into an overflow accumulate in `parse.c` is caught only cross-file, the callee alone
stays silent, and a guarded callee stays clear.

FIRST measure was in the WRONG mode. The initial ON-vs-OFF re-measure used `_scan_all`'s
default `FrameScanner` (`library_mode=False`), but the 2/27 baseline and production
`check-change` use `library_mode=True` (RESULTS.md). Re-measured correctly, keyed on
`(path, line, cwe)` (fingerprint-keyed counts were inflated by churn: the same `(file,line,cwe)`
appearing as both NEW and LOST when cross-file changes a flow's ordinal) and scoped to the
commit's CHANGED files (what `check-change` actually scores):
- catches: 0 gained, 0 lost -- A3.3 is catch-NEUTRAL on this corpus. The corpus bugs are all
  WITHIN-file library-API bugs (e.g. mbedtls numeric-oid is a split-statement add-overflow
  after a guarded multiply, missed per-file in BOTH modes), so cross-file resolution has no
  catch upside here. Its value is unseen genuinely-cross-file bugs (the unit test), not this set.
- the new findings were DEEP transitive cascades: `argv` (lua's interpreter CLI) through many
  cross-file hops into `lvm.c` VM arithmetic (CWE-190/191/120), a `$ret1` several hops into
  c-ares `ares_buf.c` (CWE-22), lua `lstrlib.c` size arithmetic -- general-purpose internal
  code lit up because one IPAState over a whole C codebase lets a source taint the entire call
  graph. The true positive, by contrast, is a SINGLE forward hop.

Fix: a depth-1 cap. `IPAState.cross_callees` (computed statically in `_build_c_cross`, before
the fixpoint, so order-independent) is every procedure that is the target of a cross-file call
edge; `_record_entry_taints` refuses to seed taint across a FURTHER boundary from such a
procedure. Cross-file C taint therefore flows exactly one forward hop -- a caller's tainted
argument into the directly-called function -- which keeps the unit-test catch and kills the deep
cascades. Also fixed the latent `_var_range_facts`/`_declared_int_type` None-unpack crash (an
ON-only zlib crash the whole-tree pass reached; independently worth keeping).

Gate, with the cap, on the 7 real repos (c-ares, libexpat, libpng, lua, mbedtls, zlib,
synthetic), buggy tree, ON vs OFF:
- `library_mode=True` (gate methodology): catches 0 gained / 0 lost; real-new in CHANGED files
  **0 / 27**; 154 tree-wide (all in test/fuzz/contrib, not scored by check-change).
- `library_mode=False` (default `frame scan`): catches 0 / 0; real-new in CHANGED files
  **0 / 27**; 103 tree-wide (same non-production tail).
- Full suite 8931 passed, ruff clean. Juliet multi-file benign-FP differential 0 delta (the cap
  only removes cross-file taint, never adds). SAST F1 unchanged by construction: the cap gate is
  inert when `cross_callees` is empty (populated only in `_build_c_cross`, C/C++-only), and the
  SAST runner scans per-file (`scan_file`), never building the group.

Residual known limit: a whole-tree `frame scan` of a large C codebase gains a tail of cross-file
findings in test/fuzz/contrib/stdlib code (the 103-154 above). These are invisible to
`check-change` (changed-file-scoped) and do not regress the gate, but a future refinement could
bound the group by connected component / directory to quiet them for full scans.
