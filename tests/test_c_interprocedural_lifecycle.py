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

import os

import pytest

from frame.sil import FrameScanner

CTX = "struct ctx { char *buf; };\n"

_LIBPNG_PACK = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "benchmarks", "packs", "libpng.toml")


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


# =============================================================================
# The libpng struct-member double-free: a field freed, then a may-longjmp
# allocation wrapper called before the field is reset. Modelled by the libpng
# project pack ([[function]] png_free frees arg 1, png_malloc may_longjmp).
# =============================================================================

_PNG_SET = (
    '#include "png.h"\n'
    "struct png_struct {{ char *palette; }};\n"
    "void png_set_PLTE(struct png_struct *png_ptr, int n) {{\n"
    "    png_free(png_ptr, png_ptr->palette);\n"
    "{middle}"
    "    png_ptr->palette = png_malloc(png_ptr, n);\n"
    "}}\n")


def _png_cwes(src):
    r = FrameScanner(language="c", verify=False, packs=[_LIBPNG_PACK]).scan(src, "pngset.c")
    return {v.cwe_id for v in r.vulnerabilities}


def test_libpng_freed_member_dangling_across_may_longjmp_alloc():
    # png_free releases png_ptr->palette (arg 1), then png_malloc may longjmp on
    # failure before the field is reassigned: the field dangles on that error path
    # and the cleanup double-frees it.
    assert "CWE-415" in _png_cwes(_PNG_SET.format(middle=""))


def test_libpng_nulling_the_member_removes_the_finding():
    # The hardening fix: png_ptr->palette = NULL between the free and the realloc.
    fixed = _PNG_SET.format(middle="    png_ptr->palette = 0;\n")
    assert "CWE-415" not in _png_cwes(fixed)


def test_libpng_pack_detect_gates_the_facts():
    # Without the png.h include the pack does not apply, so png_free / png_malloc
    # are unknown and nothing is reported.
    no_include = _PNG_SET.format(middle="").replace('#include "png.h"\n', "")
    assert "CWE-415" not in _png_cwes(no_include)


def test_libpng_alloc_without_a_prior_free_is_not_a_finding():
    src = ('#include "png.h"\n'
           "struct png_struct { char *palette; };\n"
           "void g(struct png_struct *png_ptr, int n) { png_ptr->palette = png_malloc(png_ptr, n); }\n")
    assert "CWE-415" not in _png_cwes(src)


def test_libpng_pack_is_valid():
    from frame.sil.packs.loader import PackSet
    packs = PackSet.build(extra=[_LIBPNG_PACK]).for_language("c")
    assert any(p.name == "libpng" for p in packs)


def test_libpng_distinct_field_frees_are_not_a_double_free():
    # png_free releases argument 1, so freeing two DISTINCT fields of one context object
    # is two single frees, not a double free of the context. Every C memory analyzer must
    # release frees_arg, not argument 0 (freeing arg 0 = png_ptr twice read as CWE-415).
    src = ('#include "png.h"\n'
           "struct png_struct { char *a; char *b; };\n"
           "void f(struct png_struct *png_ptr) {\n"
           "    png_free(png_ptr, png_ptr->a);\n"
           "    png_free(png_ptr, png_ptr->b);\n"
           "    png_ptr->a = 0;\n"
           "    png_ptr->b = 0;\n"
           "}\n")
    assert "CWE-415" not in _png_cwes(src)


def test_libpng_chained_reset_clears_both_fields():
    # The same distinct-field frees followed by a chained reset `a = b = NULL;`.
    src = ('#include "png.h"\n'
           "struct png_struct { char *a; char *b; };\n"
           "void f(struct png_struct *png_ptr) {\n"
           "    png_free(png_ptr, png_ptr->a);\n"
           "    png_free(png_ptr, png_ptr->b);\n"
           "    png_ptr->a = png_ptr->b = 0;\n"
           "}\n")
    assert "CWE-415" not in _png_cwes(src)


# Real libpng wraps the may-longjmp allocation: a C cast `(png_bytep)png_calloc(...)` or the
# `png_voidcast(type, png_calloc(...))` macro (a pngpriv.h macro invisible to a single-file
# parse, so it reads as a call with the allocation nested in an argument). The dangling-field
# check must see the may-longjmp call through the wrapper, and the NULL-the-field fix must still
# clear it -- this is the actual change-check discriminator for the libpng double-free class.

_PNG_CAST = (
    '#include "png.h"\n'
    "typedef char *png_bytep;\n"
    "struct png_struct {{ png_bytep pal; }};\n"
    "void f(struct png_struct *png_ptr, int n) {{\n"
    "    png_free(png_ptr, png_ptr->pal);\n"
    "{middle}"
    "    png_ptr->pal = (png_bytep)png_calloc(png_ptr, n);\n"
    "}}\n")

_PNG_VOIDCAST = (
    '#include "png.h"\n'
    "typedef char *png_colorp;\n"
    "struct png_struct {{ png_colorp pal; }};\n"
    "void f(struct png_struct *png_ptr, int n) {{\n"
    "    png_free(png_ptr, png_ptr->pal);\n"
    "{middle}"
    "    png_ptr->pal = png_voidcast(png_colorp, png_calloc(png_ptr, n));\n"
    "}}\n")


def test_libpng_may_longjmp_through_cast_is_flagged():
    assert "CWE-415" in _png_cwes(_PNG_CAST.format(middle=""))


def test_libpng_may_longjmp_through_cast_reset_is_clean():
    assert "CWE-415" not in _png_cwes(_PNG_CAST.format(middle="    png_ptr->pal = 0;\n"))


def test_libpng_may_longjmp_through_voidcast_wrapper_is_flagged():
    assert "CWE-415" in _png_cwes(_PNG_VOIDCAST.format(middle=""))


def test_libpng_may_longjmp_through_voidcast_wrapper_reset_is_clean():
    assert "CWE-415" not in _png_cwes(_PNG_VOIDCAST.format(middle="    png_ptr->pal = 0;\n"))
