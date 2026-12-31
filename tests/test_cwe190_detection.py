"""CWE-190 (integer overflow) in C/C++, decided by the solver: attacker data in an operand of
`*`, `+` or a constant `<<`, whose declared integer type is known, and a path on which the
result can exceed the maximum of the type the usual arithmetic conversions give. A guard that
keeps the result in range clears it; nothing depends on a variable's name."""

import pytest

from frame.sil.scanner import FrameScanner

HDR = "#include <stdio.h>\n#include <stdlib.h>\n#include <stdint.h>\n"


def cwe190(*body, language="c"):
    src = HDR + "void f(void)\n{\n" + "\n".join(body) + "\n}\n"
    r = FrameScanner(language=language, verify=False).scan(src, "t.c" if language == "c" else "t.cpp")
    assert not r.errors, r.errors
    return [v.line for v in r.vulnerabilities if v.cwe_id == "CWE-190"]


READ = ("char in[16];", "fgets(in, 16, stdin);")


@pytest.mark.parametrize("decl, use", [
    ("int d = atoi(in);", "int r = d * d;"),
    ("int d = atoi(in);", "int r = d * 2;"),
    ("int d = atoi(in);", "int r = d + 1;"),
    ("unsigned d = atoi(in);", "unsigned r = d << 20;"),
    ("int d = atoi(in);", "int r = 7; r += d;"),
    ("int d = atoi(in);", "int r = 3; r *= d;"),
    ("int64_t d = atoll(in);", "int64_t r = d * 2;"),
])
@pytest.mark.parametrize("language", ["c", "cpp"])
def test_attacker_arithmetic_that_can_exceed_the_type_is_reported(decl, use, language):
    assert cwe190(*READ, decl, use, 'printf("%d", (int)r);', language=language)


@pytest.mark.parametrize("lines", [
    # a guard that keeps the result in range
    ("int d = atoi(in);", "if (d < 1000) {", "int r = d * 2;", 'printf("%d", r);', "}"),
    ("int d = atoi(in);", "if (d > -46341 && d < 46341) {", "int r = d * d;", 'printf("%d", r);', "}"),
    ("int d = atoi(in);", "if (d >= 2147483647) {", "return;", "}", "int r = d + 1;", 'printf("%d", r);'),
    # promoted to int: a char squared cannot overflow it (narrowing it back is CWE-197)
    ("char c = in[0];", "int r = c * c;", 'printf("%d", r);'),
    # no attacker data
    ("int d = 5;", "int r = d * 2;", 'printf("%d", r);'),
    # a platform-dependent width is not guessed
    ("long d = atol(in);", "long r = d * 2;", 'printf("%ld", r);'),
    # a variable shift amount is not modelled
    ("int d = atoi(in);", "int r = 1 << d;", 'printf("%d", r);'),
])
def test_in_range_or_unknown_is_not(lines):
    assert not cwe190(*READ, *lines)


def test_a_guard_too_loose_for_the_multiplier_is_still_reported():
    assert cwe190(*READ, "int d = atoi(in);", "if (d < 2000000000) {", "int r = d * 2;",
                  'printf("%d", r);', "}")


def test_parameters_without_attacker_data_are_not_reported():
    src = HDR + "int area(int a, int b)\n{\n    return a * b;\n}\n"
    r = FrameScanner(language="c", verify=False).scan(src, "t.c")
    assert not [v for v in r.vulnerabilities if v.cwe_id == "CWE-190"]


# --- Overflow through a pointer dereference (the mbedtls numeric-oid accumulate idiom) --------
# An operand of `*`/`+` may be a single-level pointer deref `*value` of a modelled integer
# pointee, not only a plain variable. The arithmetic is checked wherever it is written,
# including a store through the pointer (`*value = *value * 10 + digit`). A guard that keeps
# the accumulate in range -- even one expressed through another variable -- clears it.

def _scan190(src, language="c"):
    r = FrameScanner(language=language, verify=False).scan(src, "t.c" if language == "c" else "t.cpp")
    assert not r.errors, r.errors
    return [v.line for v in r.vulnerabilities if v.cwe_id == "CWE-190"]


# A caller reads attacker input and passes it into the parse function, so taint reaches the
# pointee (a bare parse function with no caller has no attacker data -- correctly silent).
_CALLER = ('\nvoid driver(void)\n{\n  char in[32];\n  fgets(in, 32, stdin);\n'
           '  unsigned int out;\n  parse(&out, in, in + 32);\n  printf("%u", out);\n}\n')

_PARSE_BUG = (HDR + "int parse(unsigned int *value, const char *p, const char *end)\n{\n"
              "  *value = 0;\n"
              "  while (p < end) {\n"
              "    unsigned int digit = (unsigned int)(*p - '0');\n"
              "    *value = *value * 10 + digit;\n"   # overflow: no guard
              "    p++;\n  }\n  return 0;\n}\n") + _CALLER

_PARSE_SAFE = (HDR + "int parse(unsigned int *value, const char *p, const char *end)\n{\n"
               "  *value = 0;\n"
               "  while (p < end) {\n"
               "    unsigned int digit = (unsigned int)(*p - '0');\n"
               "    if (*value > (UINT_MAX - digit) / 10)\n      return -1;\n"
               "    *value = *value * 10 + digit;\n"
               "    p++;\n  }\n  return 0;\n}\n") + _CALLER


def test_overflow_accumulated_through_a_pointer_is_reported():
    assert _scan190(_PARSE_BUG)


def test_guarded_pointer_accumulate_is_clear():
    # The guard bounds the result through `digit`; discharging the multiply needs `digit`'s
    # own (unsigned) range, which the solver query now asserts for every path variable.
    assert not _scan190(_PARSE_SAFE)


def test_direct_pointer_deref_arithmetic_is_reported():
    src = (HDR + "void g(unsigned int *value, const char *p)\n{\n"
           "  *value = (unsigned int)(*p - '0');\n"
           "  unsigned int r = *value * 10;\n"
           '  printf("%u", r);\n}\n'
           "void driver(void)\n{\n  char in[32];\n  fgets(in, 32, stdin);\n"
           "  unsigned int out;\n  g(&out, in);\n}\n")
    assert _scan190(src)


def test_guard_through_another_variable_clears_a_plain_local_too():
    # The same query fix removes a pre-existing false positive on a guarded local accumulate.
    src = (HDR + "void f(void)\n{\n  char in[32];\n  fgets(in, 32, stdin);\n"
           "  unsigned int acc = 0; int i;\n  for (i = 0; i < 32; i++) {\n"
           "    unsigned int digit = (unsigned int)(in[i] - '0');\n"
           "    if (acc > (UINT_MAX - digit) / 10) return;\n"
           "    acc = acc * 10 + digit;\n  }\n  printf(\"%u\", acc);\n}\n")
    assert not _scan190(src)
