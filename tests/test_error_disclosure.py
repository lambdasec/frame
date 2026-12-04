"""An exception's text (`error_detail`: Java `Throwable.getMessage`, C# `Exception.Message` / `StackTrace` /
`ToString`) is internal detail, never attacker data: it is CWE-209 where it reaches the client (a
response body, `sendError`'s message) and no finding anywhere else. Java catch clauses are also
entered from before the try body, so a body that always returns still has its handlers analysed."""

import pytest

from frame.sil.scanner import FrameScanner


def _cwes(code, language, name):
    r = FrameScanner(language=language, verify=False).scan(code, name)
    assert not r.errors, r.errors
    return {v.cwe_id for v in r.vulnerabilities}


_JAVA = ("import java.io.IOException;\nimport javax.servlet.http.*;\nimport org.slf4j.Logger;\n"
         "import org.springframework.http.ResponseEntity;\nimport org.springframework.web.bind.annotation.*;\n\n"
         "@RestController\npublic class C {{\n  private Logger log;\n"
         "  @PostMapping(\"/x\")\n  public ResponseEntity<?> x(HttpServletResponse response, @RequestParam String a) "
         "throws IOException {{\n    try {{\n      Integer.parseInt(a);\n      return ResponseEntity.ok(\"done\");\n"
         "    }} catch (Exception e) {{\n      {handler}\n    }}\n  }}\n}}\n")


@pytest.mark.parametrize("handler, flagged", [
    ('return ResponseEntity.badRequest().body("failed: " + e.getMessage());', True),
    ('response.sendError(400, e.getMessage()); return null;', True),
    ('String m = e.getLocalizedMessage(); response.getWriter().println(m); return null;', True),
    ('log.error("failed: " + e.getMessage()); return ResponseEntity.badRequest().body("failed");', False),
    ('return ResponseEntity.badRequest().body("failed");', False),
])
def test_java_exception_text_to_the_client(handler, flagged):
    found = _cwes(_JAVA.format(handler=handler), "java", "C.java")
    assert ("CWE-209" in found) is flagged
    assert "CWE-79" not in found            # an exception's text is not XSS


def test_java_catch_of_a_body_that_always_returns_is_analysed():
    code = _JAVA.format(handler='return ResponseEntity.badRequest().body(e.getMessage());')
    assert "CWE-209" in _cwes(code, "java", "C.java")
    # attacker data in the handler still reaches its sink
    sqli = (_JAVA.replace("import org.slf4j.Logger;\n", "import org.slf4j.Logger;\nimport java.sql.*;\n")
            .format(handler='try { DriverManager.getConnection("jdbc:h2:mem:x").createStatement()'
                            '.executeQuery("select * from t where a = \'" + a + "\'"); } '
                            'catch (SQLException s) { } return null;'))
    assert "CWE-89" in _cwes(sqli, "java", "C.java")


def test_csharp_exception_message_to_the_client():
    code = ("using System;\nusing Microsoft.AspNetCore.Mvc;\n\npublic class C : Controller {\n"
            "  [HttpGet(\"/x\")]\n  public IActionResult X(string a) {\n    try { int.Parse(a); return Ok(); }\n"
            "    catch (Exception e) { return Content(\"failed: \" + e.Message); }\n  }\n}\n")
    assert "CWE-209" in _cwes(code, "csharp", "C.cs")
