"""Third-party JavaScript (`specs/data/third-party-js.toml`): library copies and bundles are known by
their directory, name, minified shape, or the call a library's module file begins with (Ace's
`ace.define(...)`). A credential-named variable in such a file is the library's, not the
application's secret (Ace's lexer rules are full of `token: "comment.doc"`); a provider-format
credential is still reported in any file."""

from frame.sil.scanner import FrameScanner
from frame.sil.specs.third_party_js import load

_ACE_MODE = ('/* ***** BEGIN LICENSE BLOCK ***** */\n'
             'ace.define("ace/mode/java_highlight_rules", ["require", "exports"], function(require, exports) {\n'
             '  var rules = { start: [ { token : "comment.doc.tag", regex : "@[\\\\w]+" },\n'
             '                         { token : "keyword", regex : "\\\\b(?:class|new)\\\\b" } ] };\n'
             '  var token = "comment.doc";\n  exports.rules = rules;\n});\n')
_APP = 'var token = "comment.doc";\nmodule.exports = { token };\n'


def test_a_library_module_file_is_third_party():
    t = load()
    assert t.is_third_party("static/js/libs/mode-java.js", _ACE_MODE)
    assert not t.is_third_party("src/app.js", _APP)
    assert not t.is_third_party("src/editor.js", "const ace = require('ace');\nace.define('x', [], f);\n"
                                "function f() {}\n".replace("const ace", "// uses ace\nconst ace"))


def _secrets(code, name):
    r = FrameScanner(language="javascript", verify=False).scan(code, name)
    return [v for v in r.vulnerabilities if v.cwe_id in ("CWE-798", "CWE-259", "CWE-321")]


def test_a_credential_named_variable_in_a_library_is_not_the_apps_secret():
    assert not _secrets(_ACE_MODE, "static/js/libs/mode-java.js")
    assert _secrets(_APP, "src/app.js")          # the same binding in the application's own file


def test_a_provider_credential_is_reported_in_a_library_too():
    key = "AKIA" + "IOSFODNN7" + "EXAMPLX"
    code = _ACE_MODE.replace('var token = "comment.doc";', f'var awsKey = "{key}";')
    assert any(v.cwe_id == "CWE-798" for v in _secrets(code, "static/js/libs/mode-java.js"))
