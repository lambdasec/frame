"""Interprocedural, field-sensitive heap-lifecycle composition for C/C++.

The intra-procedural double-free / use-after-free detectors see one function at a
time. The real bugs of this class (libpng's double-free of `png_ptr->palette`,
mbedtls's use-after-free of `ssl->in_offt`) span functions and files: one function
frees a field of a long-lived context object and leaves it dangling, another frees
or uses the same field later. Neither function alone is a defect.

This cluster composes the two halves through a procedure SUMMARY carried on
`ReturnSummary.param_freed_fields`: a pointer parameter's field that a procedure
freed and left dangling at exit (freed on some exit path, not reassigned or nulled
-- an assignment clears the name from the `freed` set, so membership at exit means
still freed). At a call site the callee's summary frees the caller's matching field
(`_apply_freed_field_lifecycle`), so a later free of that field on a jointly
feasible path is a double free. The same summary table is shared across every file
of a project, so the composition crosses file boundaries.

The derivation is FP-safe by construction: the common safe idioms
`free(c->buf); c->buf = malloc(...)` and `free(c->buf); c->buf = NULL` both
reassign the field, which drops it from `freed`, so no dangling summary is produced
and no caller is flagged. The caller-side double-free decision stays path-sensitive
and solver-checked (`_double_free_on_feasible_path`): two frees on mutually
exclusive branches are not reported.
"""

import pytest

from frame.sil import FrameScanner

CTX = "struct ctx { char *buf; };\n"


def _cwes(src, language="c"):
    result = FrameScanner(language=language, verify=False).scan(src, "t.c")
    return {v.cwe_id for v in result.vulnerabilities}


def _cwes_dir(tmp_path):
    results = FrameScanner(verify=False).scan_directory(str(tmp_path), None)
    return {v.cwe_id for r in results for v in r.vulnerabilities}


# =============================================================================
# Positives: the defect only exists once the two functions are composed.
# =============================================================================

def test_callee_leaves_field_dangling_then_caller_frees_it():
    # release() frees c->buf and does not reassign it: a dangling field at exit.
    # teardown() calls release() then frees c->buf again -- a double free only
    # visible across the call.
    src = (CTX
           + "void release(struct ctx *c) { free(c->buf); }\n"
           + "void teardown(struct ctx *c) { release(c); free(c->buf); }\n")
    assert "CWE-415" in _cwes(src)


def test_composition_chains_across_two_calls():
    # The dangling summary composes through an intermediate wrapper.
    src = (CTX
           + "void release(struct ctx *c) { free(c->buf); }\n"
           + "void wrap(struct ctx *c) { release(c); }\n"
           + "void teardown(struct ctx *c) { wrap(c); free(c->buf); }\n")
    assert "CWE-415" in _cwes(src)


def test_double_free_across_files(tmp_path):
    # The summary table is shared across the project: release() in one file leaves
    # c->buf dangling, teardown() in another frees it again.
    (tmp_path / "ctx.h").write_text(CTX + "void release(struct ctx *c);\n")
    (tmp_path / "release.c").write_text(
        '#include "ctx.h"\n#include <stdlib.h>\n'
        "void release(struct ctx *c) { free(c->buf); }\n")
    (tmp_path / "teardown.c").write_text(
        '#include "ctx.h"\n#include <stdlib.h>\n'
        "void teardown(struct ctx *c) { release(c); free(c->buf); }\n")
    assert "CWE-415" in _cwes_dir(tmp_path)


# =============================================================================
# Negatives: the safe idioms and the precision boundary.
# =============================================================================

def test_reallocated_field_is_not_dangling():
    # free(c->buf); c->buf = malloc(...) -- the field is reassigned, not dangling.
    src = (CTX
           + "void reset(struct ctx *c) { free(c->buf); c->buf = malloc(8); }\n"
           + "void teardown(struct ctx *c) { reset(c); free(c->buf); }\n")
    assert "CWE-415" not in _cwes(src)


def test_nulled_field_is_not_dangling():
    # free(c->buf); c->buf = 0 -- nulling the field clears the freed state, and a
    # later free(NULL) is a no-op.
    src = (CTX
           + "void release(struct ctx *c) { free(c->buf); c->buf = 0; }\n"
           + "void teardown(struct ctx *c) { release(c); free(c->buf); }\n")
    assert "CWE-415" not in _cwes(src)


def test_mutually_exclusive_frees_are_not_a_double_free():
    # release() under k!=0, the direct free under k==0: no single path runs both,
    # so the path-sensitive check does not report.
    src = (CTX
           + "void release(struct ctx *c) { free(c->buf); }\n"
           + "void teardown(struct ctx *c, int k) { if (k) release(c); if (!k) free(c->buf); }\n")
    assert "CWE-415" not in _cwes(src)


def test_by_value_struct_does_not_propagate():
    # A struct passed by value: the callee freed a field of its own copy, which
    # says nothing about the caller's object.
    src = (CTX
           + "void release(struct ctx c) { free(c.buf); }\n"
           + "void teardown(struct ctx c) { release(c); free(c.buf); }\n")
    assert "CWE-415" not in _cwes(src)


def test_single_release_is_not_a_double_free():
    # One call that leaves the field dangling, with no second free, is correct.
    src = (CTX
           + "void release(struct ctx *c) { free(c->buf); }\n"
           + "void teardown(struct ctx *c) { release(c); }\n")
    assert "CWE-415" not in _cwes(src)
