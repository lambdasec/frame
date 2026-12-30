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
