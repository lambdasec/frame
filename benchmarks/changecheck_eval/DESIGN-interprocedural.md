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
