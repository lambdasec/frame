"""Java configuration and API-use findings that need no taint: Spring Security's
`csrf().disable()` (CWE-352), a stack trace printed by debugging code left in (CWE-489, any caught
type is a Throwable), weak random numbers in field initializers that make a call (CWE-338), cipher
transformations read through a final String field (CWE-327, ECB and padded CBC), and a reflected
`Access-Control-Allow-Origin` header (CWE-942, not header injection)."""

import pytest

from frame.sil.scanner import FrameScanner


def _cwes(code, name="C.java"):
    r = FrameScanner(language="java", verify=False).scan(code, name)
    assert not r.errors, r.errors
    return {v.cwe_id for v in r.vulnerabilities}


@pytest.mark.parametrize("chain, flagged", [
    ('http.antMatcher("/shop/**").csrf().disable().authorizeRequests();', True),
    ("http.csrf(c -> c.disable());", True),
    ("http.csrf().ignoringAntMatchers(\"/api/**\");", False),
])
def test_csrf_disabled_is_reported_by_default(chain, flagged):
    code = ("import org.springframework.security.config.annotation.web.builders.HttpSecurity;\n"
            "public class C {\n  protected void configure(HttpSecurity http) throws Exception {\n"
            f"    {chain}\n  }}\n}}\n")
    assert ("CWE-352" in _cwes(code)) is flagged


@pytest.mark.parametrize("caught", ["Exception", "NumberFormatException", "IllegalStateException | IOException"])
def test_printed_stack_trace_is_debug_code(caught):
    code = ("import java.io.IOException;\npublic class C {\n  public void run(String s) {\n"
            f"    try {{ Integer.parseInt(s); }} catch ({caught} e) {{ e.printStackTrace(); }}\n  }}\n}}\n")
    assert "CWE-489" in _cwes(code)


def test_logged_exception_is_not_debug_code():
    code = ("import org.slf4j.Logger;\npublic class C {\n  private Logger log;\n  public void run(String s) {\n"
            "    try { Integer.parseInt(s); } catch (NumberFormatException e) { log.error(\"bad\", e); }\n  }\n}\n")
    assert "CWE-489" not in _cwes(code)


@pytest.mark.parametrize("field, flagged", [
    ("public static final int PINCODE = new Random().nextInt(10000);", True),
    ("private static final String[] S = {\"a\", \"b\"};\n"
     "  public static final String JWT_SECRET = S[new Random().nextInt(S.length)];", True),
    ("public static final int PINCODE = new SecureRandom().nextInt(10000);", False),
    ("public static final int PAGE_SIZE = new Random().nextInt(10);", False),
])
def test_weak_random_in_a_field_initializer(field, flagged):
    code = ("import java.util.Random;\nimport java.security.SecureRandom;\n"
            f"public class C {{\n  {field}\n}}\n")
    assert ("CWE-338" in _cwes(code)) is flagged


@pytest.mark.parametrize("transformation, flagged", [
    ("AES/ECB/PKCS5Padding", True),
    ("AES/CBC/PKCS5Padding", True),
    ("AES/CBC/NoPadding", False),
    ("AES/GCM/NoPadding", False),
])
def test_cipher_named_by_a_final_field(transformation, flagged):
    code = ("import javax.crypto.Cipher;\npublic class C {\n"
            f"  private final static String SPEC = \"{transformation}\";\n"
            "  public Cipher make() throws Exception { return Cipher.getInstance(SPEC); }\n}\n")
    assert ("CWE-327" in _cwes(code)) is flagged


def test_a_local_shadowing_the_field_is_not_read_as_the_constant():
    code = ("import javax.crypto.Cipher;\npublic class C {\n"
            "  private final static String SPEC = \"AES/ECB/PKCS5Padding\";\n"
            "  public Cipher make(String SPEC) throws Exception { return Cipher.getInstance(SPEC); }\n}\n")
    assert "CWE-327" not in _cwes(code)


@pytest.mark.parametrize("header, cwe", [
    ("Access-Control-Allow-Origin", "CWE-942"),
    ("access-control-allow-origin", "CWE-942"),
    ("X-Request-Echo", "CWE-113"),
])
def test_header_name_decides_the_sink_kind(header, cwe):
    code = ("import javax.servlet.http.HttpServletRequest;\nimport javax.servlet.http.HttpServletResponse;\n"
            "public class C {\n  public void go(HttpServletRequest request, HttpServletResponse response) {\n"
            "    String origin = request.getHeader(\"origin\");\n"
            f"    response.setHeader(\"{header}\", origin);\n  }}\n}}\n")
    found = _cwes(code)
    assert cwe in found
    assert found & {"CWE-942", "CWE-113"} == {cwe}


def test_a_caught_project_exception_in_a_project_scan(tmp_path):
    # one frontend translates every file of a project: each program keeps its own caught types
    (tmp_path / "b").mkdir()
    (tmp_path / "a").mkdir()
    (tmp_path / "b" / "ServiceException.java").write_text(
        "package b;\npublic class ServiceException extends Exception {\n"
        "  public ServiceException(String m) { super(m); }\n}\n")
    (tmp_path / "a" / "Svc.java").write_text(
        "package a;\nimport b.ServiceException;\npublic class Svc {\n"
        "  void work() throws ServiceException { throw new ServiceException(\"x\"); }\n"
        "  public void run() {\n    try { work(); } catch (ServiceException e) { e.printStackTrace(); }\n  }\n}\n")
    (tmp_path / "a" / "Zed.java").write_text("package a;\npublic class Zed {\n  int n() { return 1; }\n}\n")
    results = FrameScanner(verify=False).scan_directory(str(tmp_path), None)
    found = {(r.filename.rsplit("/", 1)[-1], v.cwe_id) for r in results for v in r.vulnerabilities}
    assert ("Svc.java", "CWE-489") in found
