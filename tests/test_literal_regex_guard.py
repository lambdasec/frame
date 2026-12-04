"""A regex with no metacharacter is literal text: a full match of it (`url.matches("http://ifconfig\\.pro")`,
`/^report\\.txt$/.test(name)`) pins the value to that one constant, like an equality test, and
clears it for every sink. A pattern with any metacharacter (`.*`, a class, `|`) proves nothing
beyond what the safe-charset rule already reads from it."""

import pytest

from frame.sil.scanner import FrameScanner
from frame.sil.translator import SILTranslator


def _cwes(code, language, name):
    r = FrameScanner(language=language, verify=False).scan(code, name)
    assert not r.errors, r.errors
    return {v.cwe_id for v in r.vulnerabilities}


_JAVA = ("import java.io.InputStream;\nimport java.net.URL;\n"
         "import org.springframework.web.bind.annotation.*;\n\n@RestController\npublic class Fetch {\n"
         "  @PostMapping(\"/fetch\")\n  public String fetch(@RequestParam String url) throws Exception {\n"
         "    if (url.matches(\"{pattern}\")) {{\n"
         "      try (InputStream in = new URL(url).openStream()) {{ return new String(in.readAllBytes()); }}\n"
         "    }}\n    return \"\";\n  }}\n}}\n")


@pytest.mark.parametrize("pattern, flagged", [
    ("http://ifconfig\\\\.pro", False),        # WebGoat SSRFTask2: one fixed URL
    ("http://.*", True),                        # any URL with that scheme
    ("http://(ifconfig|example)\\\\.pro", True),   # alternation: not literal text
])
def test_java_string_matches(pattern, flagged):
    code = _JAVA.replace("{pattern}", pattern).replace("{{", "{").replace("}}", "}")
    assert ("CWE-918" in _cwes(code, "java", "Fetch.java")) is flagged


@pytest.mark.parametrize("test, flagged", [
    ("/^report\\.txt$/.test(name)", False),
    ("/report\\.txt/.test(name)", True),     # unanchored: "x; rm -rf /; report.txt" matches
    ("/^report.*$/.test(name)", True),
])
def test_javascript_regex_test(test, flagged):
    code = ("const { exec } = require('child_process');\nconst app = require('express')();\n"
            "app.get('/r', (req, res) => {\n  const name = req.query.name;\n"
            f"  if ({test}) {{\n    exec('cat ' + name);\n  }}\n  res.send('ok');\n}});\n")
    assert ("CWE-78" in _cwes(code, "javascript", "a.js")) is flagged


@pytest.mark.parametrize("pattern, expected", [
    (r"http://ifconfig\.pro", (False, False)),
    (r"^admin$", (True, True)),
    (r"\d+", None),
    (r"a.b", None),
    (r"a|b", None),
    ("", None),
])
def test_literal_regex(pattern, expected):
    assert SILTranslator._literal_regex(pattern) == expected
