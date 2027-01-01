"""CWE-191, 194, 195 and 197 in C/C++, decided by the solver over the path facts and each
operand's declared integer type (the same machinery as CWE-190, tests/test_cwe190_detection.py).
Each positive is paired with the guard or type that clears it; nothing depends on a name."""

import pytest

from frame.sil.scanner import FrameScanner

HDR = "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdint.h>\n"
READ = ("char in[16];", "fgets(in, 16, stdin);")


def found(cwe, *body, language="c"):
    src = HDR + "void f(void)\n{\n" + "\n".join(READ + body) + "\n}\n"
    r = FrameScanner(language=language, verify=False).scan(src, "t.c" if language == "c" else "t.cpp")
    assert not r.errors, r.errors
    return [v.line for v in r.vulnerabilities if v.cwe_id == cwe]


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_underflow(language):
    assert found("CWE-191", "int d = atoi(in);", "int r = d - 1;", 'printf("%d", r);', language=language)
    assert found("CWE-191", "unsigned d = atoi(in);", "unsigned r = d - 1;", 'printf("%u", r);', language=language)
    assert found("CWE-191", "int d = atoi(in);", "if (d < 0) {", "int r = d * 2;", 'printf("%d", r);', "}",
                 language=language)


@pytest.mark.parametrize("lines", [
    ("int d = atoi(in);", "if (d > -2147483647) {", "int r = d - 1;", 'printf("%d", r);', "}"),
    ("int d = atoi(in);", "if (d > 0) {", "int r = d * 2;", 'printf("%d", r);', "}"),
    ("int d = 5;", "int r = d - 1;", 'printf("%d", r);'),
])
def test_no_underflow(lines):
    assert not found("CWE-191", *lines)


def test_truncation():
    assert found("CWE-197", "int d = atoi(in);", "short s = d;", 'printf("%d", s);')
    assert found("CWE-197", "short d = (short)atoi(in);", "char c = (char)d;", 'printf("%d", c);')


@pytest.mark.parametrize("lines", [
    ("int d = atoi(in);", "if (d >= 0 && d < 100) {", "char c = (char)d;", 'printf("%d", c);', "}"),
    ("short d = (short)atoi(in);", "int i = d;", 'printf("%d", i);'),      # widening
    ("int d = atoi(in);", "unsigned u = d;", 'printf("%u", u);'),         # same width: not truncation
])
def test_no_truncation(lines):
    assert not found("CWE-197", *lines)


_COPY = ("char src[100];", "char dst[100];", "memset(src, 'A', 99);")


def test_negative_size_from_int_is_cwe_195():
    assert found("CWE-195", *_COPY, "int n = atoi(in);", "if (n < 100) {", "memcpy(dst, src, n);", "}")


def test_negative_size_from_short_is_cwe_194():
    assert found("CWE-194", *_COPY, "short n = (short)atoi(in);", "if (n < 100) {", "memcpy(dst, src, n);", "}")


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_library_mode_taints_parameters(language):
    # A library function has no entry point, so by default an overflow on its parameters is
    # not reported (no attacker source). `library_mode` treats the parameters as untrusted,
    # the recall lever change-check relies on (its before/after diff cancels the stable
    # findings this produces). Off: nothing; on: the parameter-driven overflow is reported.
    src = (HDR + "size_t f(uint32_t w)\n{\n  size_t rb = w * 4;\n  return rb;\n}\n")
    name = "t.c" if language == "c" else "t.cpp"
    off = FrameScanner(language=language, verify=False, library_mode=False).scan(src, name)
    on = FrameScanner(language=language, verify=False, library_mode=True).scan(src, name)
    assert not [v for v in off.vulnerabilities if v.cwe_id == "CWE-190"]
    assert [v for v in on.vulnerabilities if v.cwe_id == "CWE-190"]


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_widening_cast_on_an_operand_clears_the_overflow(language):
    # `w * 4` overflows 32 bits; the width comes from the operand AS WRITTEN, so an explicit
    # widening cast on the operand (`(size_t)w * 4`, a 64-bit multiply) clears it, while the
    # uncast form is still reported. This is what makes a change-check diff surface a fix that
    # only adds the cast (otherwise both states flag and the finding cancels).
    assert found("CWE-190", "uint32_t w = (uint32_t)atoi(in);", "size_t rb = w * 4;",
                 'printf("%zu", rb);', language=language)
    assert not found("CWE-190", "uint32_t w = (uint32_t)atoi(in);", "size_t rb = (size_t)w * 4;",
                     'printf("%zu", rb);', language=language)


@pytest.mark.parametrize("lines", [
    ("int n = atoi(in);", "if (n >= 0 && n < 100) {", "memcpy(dst, src, n);", "}"),
    ("int n = atoi(in);", "if (n <= 0 || n >= 100) {", "return;", "}", "memcpy(dst, src, n);"),
    ("unsigned n = atoi(in);", "if (n < 100) {", "memcpy(dst, src, n);", "}"),
    ("int n = 50;", "memcpy(dst, src, n);"),
])
def test_a_size_that_cannot_be_negative_is_not(lines):
    assert not found("CWE-195", *_COPY, *lines) and not found("CWE-194", *_COPY, *lines)


_TWO_SIDED = ("int t = atoi(in);", "short s;", "if (t > SHRT_MAX || t < SHRT_MIN)", "{", "s = -1;", "}",
              "else", "{", "s = t;", "}", 'printf("%d", s);')


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_standard_limits_are_their_values_and_cpp_conditions_are_guards(language):
    """`SHRT_MAX` is 32767 to the solver (c_int_model.LIMITS), and a C++ `if` condition (a
    `condition_clause` in tree-sitter-cpp) is a real guard, not an opaque name."""
    assert not found("CWE-197", *_TWO_SIDED, language=language)
    one_sided = tuple(x.replace(" || t < SHRT_MIN", "") for x in _TWO_SIDED)
    assert found("CWE-197", *one_sided, language=language)


def test_a_cpp_reference_is_its_variable():
    lines = ("int data;", "int &ref = data;", "data = atoi(in);", "int result = ref - 1;", 'printf("%d", result);')
    assert found("CWE-191", *lines, language="cpp")
    assert not found("CWE-191", *(x.replace("data = atoi(in);", "data = 5;") for x in lines), language="cpp")


# --- Phase A0: cross-file C/C++ integer typedef resolution -------------------------------

def test_c_type_table_resolves_integer_typedefs_and_chains():
    from frame.sil.frontends.c_frontend import CFrontend
    from frame.sil import c_type_table as ctt
    src = (b"typedef unsigned int png_uint_32;\n"
           b"typedef uint32_t uLong;\n"
           b"typedef png_uint_32 chained;\n"
           b"typedef double real_t;\n"
           b"typedef int (*cb_t)(int);\n"
           b"typedef char buf_t[64];\n"
           b"struct S { int a; unsigned short b; char *name; };\n")
    info = ctt.collect(CFrontend().parser.parse(src), src)
    resolved = ctt.resolve_int_typedefs(info.typedefs)
    assert resolved["png_uint_32"] == "unsigned int"
    assert resolved["uLong"] == "uint32_t"
    assert resolved["chained"] == "unsigned int"        # chain resolved
    assert "real_t" not in resolved                      # a float typedef is not an integer
    assert "cb_t" not in resolved and "buf_t" not in resolved   # pointer / array typedefs skipped
    assert info.struct_fields["S"] == {"a": "int", "b": "unsigned short", "name": "char *"}


def test_a_library_integer_typedef_is_modelled_by_the_overflow_check():
    # A variable declared with a library integer typedef (`png_uint_32`) is now modelled at its
    # resolved width, so an overflow on it is reported in library mode exactly as it would be on
    # the written-out `unsigned int`. This was the measured #1 blocker: the typedef was unknown,
    # so no overflow candidate was ever created. Additive and sound (it only lets the check see
    # a type it would have modelled written out); off without library mode, like the base check.
    buggy = ("typedef unsigned int png_uint_32;\n"
             "unsigned int rowbytes(png_uint_32 row_width)\n{\n"
             "  unsigned int n = row_width * 4;\n  return n;\n}\n")
    on = FrameScanner(language="c", verify=False, library_mode=True).scan(buggy, "png.c")
    off = FrameScanner(language="c", verify=False, library_mode=False).scan(buggy, "png.c")
    assert [v for v in on.vulnerabilities if v.cwe_id == "CWE-190"]
    assert not [v for v in off.vulnerabilities if v.cwe_id == "CWE-190"]
    # the widening-cast fix clears it, so a change-check diff distinguishes the fix
    fixed = buggy.replace("row_width * 4", "(size_t)row_width * 4")
    fon = FrameScanner(language="c", verify=False, library_mode=True).scan(fixed, "png.c")
    assert not [v for v in fon.vulnerabilities if v.cwe_id == "CWE-190"]


def test_project_typedef_from_another_file_resolves_a_width(tmp_path):
    # The typedef lives in a header, the arithmetic in another file: the scanner's project type
    # pre-pass carries the width across, so the overflow is modelled (the cross-file reach the
    # per-file scan cannot have on its own).
    (tmp_path / "pngconf.h").write_text("typedef unsigned int png_uint_32;\n")
    (tmp_path / "png.c").write_text(
        '#include "pngconf.h"\n'
        "unsigned int rowbytes(png_uint_32 row_width)\n{\n"
        "  unsigned int n = row_width * 4;\n  return n;\n}\n")
    sc = FrameScanner(language="c", verify=False, library_mode=True)
    res = sc.scan_directory(str(tmp_path), pattern=None, extensions=[".c", ".h"])
    hits = [v for r in res for v in r.vulnerabilities if v.cwe_id == "CWE-190"]
    assert hits, "cross-file typedef width should let the overflow be modelled"


def test_struct_field_deref_operand_is_typed_for_overflow():
    # A struct-field-deref operand (`row_info->channels`) is typed through the receiver's struct
    # type and `Program.struct_fields`, so an overflow whose second operand is a field is modelled
    # (the libpng-rowbytes shape). Receiver struct type resolves same-file here; cross-file struct
    # definitions come in through the project type pre-pass. The widening-cast fix still clears it.
    buggy = ("typedef unsigned int png_uint_32;\n"
             "struct row { png_uint_32 width; unsigned char channels; unsigned int rowbytes; };\n"
             "void f(struct row *row_info)\n{\n"
             "  png_uint_32 row_width = row_info->width;\n"
             "  row_info->rowbytes = row_width * row_info->channels;\n}\n")
    on = FrameScanner(language="c", verify=False, library_mode=True).scan(buggy, "t.c")
    assert [v for v in on.vulnerabilities if v.cwe_id == "CWE-190"]
    # the field operand is bounded by its declared type, so a product of non-negatives is not
    # reported as a spurious underflow (CWE-191)
    assert not [v for v in on.vulnerabilities if v.cwe_id == "CWE-191"]
    off = FrameScanner(language="c", verify=False, library_mode=False).scan(buggy, "t.c")
    assert not [v for v in off.vulnerabilities if v.cwe_id == "CWE-190"]
    fixed = buggy.replace("row_width * row_info->channels", "(size_t)row_width * row_info->channels")
    fon = FrameScanner(language="c", verify=False, library_mode=True).scan(fixed, "t.c")
    assert not [v for v in fon.vulnerabilities if v.cwe_id == "CWE-190"]


def test_struct_alias_resolution():
    from frame.sil.frontends.c_frontend import CFrontend
    from frame.sil import c_type_table as ctt
    src = (b"typedef struct png_row_info { unsigned int width; unsigned char channels; } png_row_info;\n"
           b"typedef png_row_info *png_row_infop;\n")
    info = ctt.collect(CFrontend().parser.parse(src), src)
    assert info.struct_fields["png_row_info"] == {"width": "unsigned int", "channels": "unsigned char"}
    assert info.struct_aliases["png_row_infop"] == "png_row_info"
    # a pointer typedef resolves to the struct key
    assert ctt.resolve_struct_key("png_row_infop", info.struct_fields, info.struct_aliases) == "png_row_info"
    assert ctt.resolve_struct_key("struct png_row_info", info.struct_fields, info.struct_aliases) == "png_row_info"


def test_c_exported_symbol_index():
    # A3.1 foundation: the cross-file call resolver maps a non-static function symbol to its
    # single defining file; static definitions and ambiguous (multiply-defined) symbols are not
    # resolved (the linker rule, never guessed). Read from the tree-sitter tree.
    from frame.sil.frontends.c_frontend import CFrontend
    from frame.sil import c_type_table as ctt
    p = CFrontend().parser
    a_src = b"static int helper(int x){return x;}\nint pub(int y){return y;}\nint proto(int);\n"
    b_src = b"int other(void){return 0;}\n"
    a = ctt.collect_defined_functions(p.parse(a_src), a_src)
    b = ctt.collect_defined_functions(p.parse(b_src), b_src)
    assert a == {"helper": True, "pub": False}          # proto is a declaration, not a definition
    assert ctt.exported_symbols({"a.c": a, "b.c": b}) == {"pub": "a.c", "other": "b.c"}
    # a symbol two files define is ambiguous and not resolved
    c_src = b"int pub(int z){return z;}\n"
    c = ctt.collect_defined_functions(p.parse(c_src), c_src)
    assert ctt.exported_symbols({"a.c": a, "c.c": c}) == {}


def test_project_exported_symbol_index_on_program(tmp_path):
    # A3.2: the scanner's `_project_c_symbols` pre-pass runs over a directory scan and the
    # exported-symbol index reaches each C program as `program.exported_symbols`, keyed by the
    # str(path) file key the translators use. A static definition is file-local and absent; a
    # symbol two files export is ambiguous and absent. Behaviour-neutral (nothing reads it yet).
    (tmp_path / "parse.c").write_text(
        "static int digit(char c){ return c - '0'; }\n"
        "int oid_parse_number(unsigned int *value, char c){ *value = *value*10 + digit(c); return 0; }\n")
    (tmp_path / "driver.c").write_text(
        "int oid_parse_number(unsigned int *, char);\n"
        "int run(char c){ unsigned int v = 0; return oid_parse_number(&v, c); }\n")
    sc = FrameScanner(language="c", verify=False, library_mode=True)
    sc.collect_programs = True
    res = sc.scan_directory(str(tmp_path), pattern=None, extensions=[".c", ".h"])
    assert res  # the scan ran
    idx = {}
    for prog in sc._hunt_programs:
        idx.update(prog.exported_symbols)
    parse_key = str(tmp_path / "parse.c")
    driver_key = str(tmp_path / "driver.c")
    # the exported (non-static) definitions resolve to their single defining file
    assert idx.get("oid_parse_number") == parse_key   # defined non-static in parse.c; a prototype in driver.c is not a definition
    assert idx.get("run") == driver_key
    # the static helper is file-local and never exported
    assert "digit" not in idx


def test_project_exported_symbol_index_drops_ambiguous(tmp_path):
    # A symbol defined non-static in two files of the scan is ambiguous and resolves to nothing
    # (the linker rule, never guessed), so it is absent from `program.exported_symbols`.
    (tmp_path / "a.c").write_text("int dup(int x){ return x; }\n")
    (tmp_path / "b.c").write_text("int dup(int y){ return y + 1; }\n")
    sc = FrameScanner(language="c", verify=False, library_mode=True)
    sc.collect_programs = True
    res = sc.scan_directory(str(tmp_path), pattern=None, extensions=[".c", ".h"])
    assert res
    for prog in sc._hunt_programs:
        assert "dup" not in prog.exported_symbols
