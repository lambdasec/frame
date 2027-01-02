"""A sink spec names an API, but whether a call is that API -- or is dangerous --
can depend on the receiver or on an argument. Each case below came from a
false positive on real code, and each is paired with the nearest true positive.

- JS `setTimeout`/`setInterval`/`eval`/`Function` are global functions. Suffix
  matching made any same-named method a code-injection sink: request.js's
  `self.req.setTimeout(timeout, fn)` is the HTTP request timeout.
- Java `setHostnameVerifier(v)` is CWE-295 only when `v` accepts every host
  (Tomcat JNDIRealm installs a configured verifier through a getter).
- Java `documentBuilder.parse(x)` is XXE only when the parser can resolve
  external entities (Tomcat WebdavServlet builds it in a same-class helper that
  installs an EntityResolver).
- JS `map.get(k)` returns the stored value, not the key, so a tainted key does
  not taint the result; likewise `map.has(k)` / `set.has(k)`. Only on a receiver
  the type model proves is a Map/Set -- an unproven `.get` keeps default
  argument->result propagation.
"""

import pytest

from frame.sil.scanner import FrameScanner


def findings(code, language, name):
    r = FrameScanner(language=language).scan(code, name)
    assert not r.errors, r.errors
    return {(v.cwe_id, v.line) for v in r.vulnerabilities}


def cwes(code, language, name):
    return {c for c, _ in findings(code, language, name)}


# An Express application: its handlers' request objects are what the express pack makes attacker data.
APP = "const express = require('express');\nconst app = express();\n"


# ---- JS: global functions are not methods --------------------------------

def _express(stmt):
    return (APP + "app.get('/x', function (req, res) {\n"
            "  var code = req.query.code;\n"
            f"  {stmt}\n"
            "  res.send('ok');\n"
            "});\n")


@pytest.mark.parametrize("stmt", [
    "req.socket.setTimeout(code, function () {});",
    "var self = this;\n  self.req.setTimeout(code, function () { self.abort(); });",
    "var timer = makeTimer();\n  timer.setInterval(code, 10);",
    "var scope = makeScope();\n  scope.eval(code);",
])
def test_js_method_sharing_a_global_name_is_not_code_injection(stmt):
    assert "CWE-94" not in cwes(_express(stmt), "javascript", "t.js")


@pytest.mark.parametrize("stmt", [
    "setTimeout(code, 10);",
    "setInterval(code, 10);",
    "window.setTimeout(code, 10);",
    "globalThis.eval(code);",
    "eval(code);",
])
def test_js_global_code_sinks_still_flagged(stmt):
    assert "CWE-94" in cwes(_express(stmt), "javascript", "t.js")


def test_js_suffix_matching_still_reaches_member_specs():
    # A member chain reaches the row of the value it names: `models.sequelize` is a Sequelize
    # instance (sequelize-cli's models/index.js shape), so `models.sequelize.query` is its query.
    code = (APP + "const { Sequelize } = require('sequelize');\nconst models = {};\n"
            "models.sequelize = new Sequelize('sqlite::memory:');\n"
            "app.get('/u', function (req, res) {\n"
            "  var id = req.query.id;\n"
            "  models.sequelize.query('SELECT * FROM u WHERE id = ' + id);\n"
            "  res.send('ok');\n"
            "});\n")
    assert "CWE-89" in cwes(code, "javascript", "t.js")


# ---- JS: Map/Set lookups carry the stored value, not the key -------------

def _lookup_app(decl, stmt, language="javascript"):
    # `cmd` is whatever the lookup returns; a tainted key must not make it attacker data.
    return ("const { execSync } = require('child_process');\n"
            + APP + decl + "\n"
            "app.get('/x', function (req, res) {\n"
            f"  var cmd = {stmt}\n"
            "  execSync('git log ' + cmd);\n"
            "  res.send('ok');\n"
            "});\n")


@pytest.mark.parametrize("decl,stmt,language", [
    # a receiver the type model proves is a Map/WeakMap/Set: the key does not flow to the result
    ("const lookup = new Map();", "lookup.get(req.query.id);", "javascript"),
    ("const lookup = new WeakMap();", "lookup.get(req.query.id);", "javascript"),
    ("const lookup = new Map();", "lookup.has(req.query.id) ? 'y' : 'n';", "javascript"),
    ("const lookup = new Set();", "lookup.has(req.query.id) ? 'y' : 'n';", "javascript"),
    ("const lookup = new Map<string, string>();", "lookup.get(req.query.id);", "typescript"),
])
def test_js_keyed_lookup_key_does_not_taint_result(decl, stmt, language):
    assert "CWE-78" not in cwes(_lookup_app(decl, stmt, language),
                                language, "t.ts" if language == "typescript" else "t.js")


@pytest.mark.parametrize("decl,stmt", [
    # receiver not proven a Map: default argument->result propagation is kept
    ("", "unknownThing.get(req.query.id);"),
    # Set has no get: only the methods the type model lists are receiver-only
    ("const lookup = new Set();", "lookup.get(req.query.id);"),
])
def test_js_unproven_keyed_lookup_still_propagates(decl, stmt):
    assert "CWE-78" in cwes(_lookup_app(decl, stmt), "javascript", "t.js")


def test_js_key_reaching_sink_directly_still_flagged():
    # the lookup result is clean, but the key itself at the sink is still attacker data
    code = _lookup_app("const lookup = new Map();",
                       "lookup.get(req.query.id);\n  execSync('echo ' + req.query.id);")
    assert "CWE-78" in cwes(code, "javascript", "t.js")


# ---- JS: Map/Set writes store the value, so a later lookup carries it ------

@pytest.mark.parametrize("decl,store,read", [
    # `map.set(k, v)` stores v into a proven Map; `map.get(k)` then returns attacker data
    ("const m = new Map();", "m.set('k', req.query.v);", "m.get('k')"),
    ("const m = new WeakMap();", "m.set(obj, req.query.v);", "m.get(obj)"),
])
def test_js_map_set_then_get_carries_stored_value(decl, store, read):
    code = (APP + decl + "\napp.get('/x', function (req, res) {\n"
            f"  {store}\n  eval({read});\n  res.send('ok');\n}});\n")
    assert "CWE-94" in cwes(code, "javascript", "t.js")


def test_js_set_add_then_iterate_carries_stored_value():
    # `set.add(v)` stores v into a proven Set; iterating it yields attacker data
    code = (APP + "const s = new Set();\napp.get('/x', function (req, res) {\n"
            "  s.add(req.query.v);\n  for (const item of s) { eval(item); }\n"
            "  res.send('ok');\n});\n")
    assert "CWE-94" in cwes(code, "javascript", "t.js")


def test_js_map_set_tainted_key_constant_value_stays_clean():
    # the stored VALUE is a constant; a tainted key must not make the looked-up value attacker data
    code = (APP + "const m = new Map();\napp.get('/x', function (req, res) {\n"
            "  m.set(req.query.v, 'safe-constant');\n  eval(m.get('k'));\n"
            "  res.send('ok');\n});\n")
    assert "CWE-94" not in cwes(code, "javascript", "t.js")


def test_js_set_add_on_unproven_receiver_does_not_store():
    # `obj.add(v)` on a receiver the type model cannot prove a Set is not a collection write:
    # a later `obj.get('k')` keeps default propagation rather than a spurious stored-value flow
    code = (APP + "app.get('/x', function (req, res) {\n"
            "  const bag = makeBag();\n  bag.add(req.query.v);\n  eval(bag.other());\n"
            "  res.send('ok');\n});\n")
    assert "CWE-94" not in cwes(code, "javascript", "t.js")


# ---- JS: the receiver-only key precision holds when the lookup is NESTED ----
# A `map.get(key)` written directly in an expression (not assigned to a variable) must drop the
# tainted key just as the assignment form does -- the key reaches neither the result nor the sink.

@pytest.mark.parametrize("sink", [
    "eval(m.get(req.query.k));",                         # TaintSink argument
    "execSync(m.get(req.query.k));",                     # spec sink argument
    "execSync('echo ' + m.get(req.query.k));",           # concatenated into a sink
    "eval(`x${m.get(req.query.k)}`);",                   # template-literal interpolation
    "eval(m.has(req.query.k) ? 'y' : 'n');",             # has() -> boolean, key still dropped
])
def test_js_nested_keyed_lookup_key_does_not_reach_sink(sink):
    code = ("const { execSync } = require('child_process');\n" + APP
            + "app.get('/x', function (req, res) {\n  const m = new Map();\n"
            f"  {sink}\n  res.send('ok');\n}});\n")
    assert not (cwes(code, "javascript", "t.js") & {"CWE-94", "CWE-78"})


def test_js_nested_keyed_lookup_with_tainted_variable_key_is_clean():
    # the key is a tainted local rather than a request path read inline: still dropped
    code = (APP + "app.get('/x', function (req, res) {\n"
            "  const k = req.query.k;\n  const m = new Map();\n  eval(m.get(k));\n"
            "  res.send('ok');\n});\n")
    assert "CWE-94" not in cwes(code, "javascript", "t.js")


def test_js_nested_keyed_lookup_of_stored_taint_still_fires():
    # the precision is about the KEY: a tainted VALUE stored under a constant key must still reach
    # the sink through a nested lookup (the recall twin of the key-drop)
    code = (APP + "app.get('/x', function (req, res) {\n"
            "  const m = new Map();\n  m.set('k', req.query.v);\n  eval(m.get('k'));\n"
            "  res.send('ok');\n});\n")
    assert "CWE-94" in cwes(code, "javascript", "t.js")


def test_js_nested_lookup_key_at_sink_directly_still_fires():
    # the key is dropped only as it flows THROUGH the lookup; the same tainted key used directly
    # at a sink in the same expression is still attacker data
    code = ("const { execSync } = require('child_process');\n" + APP
            + "app.get('/x', function (req, res) {\n  const m = new Map();\n"
            "  execSync(m.get(req.query.k) + ' ' + req.query.k);\n  res.send('ok');\n});\n")
    assert "CWE-78" in cwes(code, "javascript", "t.js")


def test_js_nested_lookup_on_unproven_receiver_still_propagates():
    # receiver not proven a Map: the nested form keeps default argument->result propagation,
    # so the key flows (no spurious precision on an arbitrary `.get`)
    code = (APP + "app.get('/x', function (req, res) {\n"
            "  const bag = makeBag();\n  eval(bag.get(req.query.k));\n  res.send('ok');\n});\n")
    assert "CWE-94" in cwes(code, "javascript", "t.js")


# ---- Java: only a permissive hostname verifier is CWE-295 ----------------

def _verifier(body, fields=""):
    return ("import javax.net.ssl.*;\n"
            "class A {\n"
            f"{fields}"
            "  void f(HttpsURLConnection c, HostnameVerifier param) {\n"
            f"{body}"
            "  }\n"
            "}\n")


@pytest.mark.parametrize("body,fields", [
    # Tomcat JNDIRealm: the configured verifier, through a getter.
    ("    c.setHostnameVerifier(getHostnameVerifier());\n",
     "  HostnameVerifier v;\n  HostnameVerifier getHostnameVerifier() {\n    return v;\n  }\n"),
    ("    c.setHostnameVerifier(param);\n", ""),
    ("    c.setHostnameVerifier((h, s) -> h.equals(\"example.com\"));\n", ""),
    ("    c.setHostnameVerifier(new HostnameVerifier() {\n"
     "      public boolean verify(String h, SSLSession s) {\n"
     "        if (h == null) {\n"
     "          return false;\n"
     "        }\n"
     "        return true;\n"
     "      }\n"
     "    });\n", ""),
    # A local that is re-assigned has no single (permissive) value.
    ("    HostnameVerifier hv = (h, s) -> true;\n"
     "    hv = param;\n"
     "    c.setHostnameVerifier(hv);\n", ""),
])
def test_java_non_permissive_verifier_is_clean(body, fields):
    found = cwes(_verifier(body, fields), "java", "A.java")
    assert not found & {"CWE-295", "CWE-327"}, found


@pytest.mark.parametrize("body,fields", [
    ("    c.setHostnameVerifier((h, s) -> true);\n", ""),
    ("    c.setHostnameVerifier((h, s) -> {\n      return true;\n    });\n", ""),
    ("    c.setHostnameVerifier(new HostnameVerifier() {\n"
     "      public boolean verify(String h, SSLSession s) {\n"
     "        return true;\n"
     "      }\n"
     "    });\n", ""),
    ("    HostnameVerifier hv = (h, s) -> true;\n    c.setHostnameVerifier(hv);\n", ""),
    ("    c.setHostnameVerifier(ALL);\n",
     "  static final HostnameVerifier ALL = (h, s) -> true;\n"),
    ("    c.setHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n", ""),
    ("    c.setHostnameVerifier(new AllowAllHostnameVerifier());\n", ""),
    ("    HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);\n", ""),
])
def test_java_permissive_verifier_is_cwe_295(body, fields):
    assert "CWE-295" in cwes(_verifier(body, fields), "java", "A.java")


# ---- Java: a hardened XML parser is not an XXE sink ----------------------

_XML_HEADER = ("import javax.xml.parsers.*;\n"
               "import org.xml.sax.*;\n"
               "import org.w3c.dom.*;\n"
               "import javax.servlet.http.*;\n"
               "class W extends HttpServlet {\n")

_PARSE_FROM_HELPER = (
    "  protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
    "    DocumentBuilder documentBuilder = getDocumentBuilder();\n"
    "    Document document = documentBuilder.parse(new InputSource(req.getInputStream()));\n"
    "  }\n")


def _helper(*config, ret="documentBuilder"):
    lines = "".join(f"    {c}\n" for c in config)
    return ("  protected DocumentBuilder getDocumentBuilder() throws Exception {\n"
            "    DocumentBuilder documentBuilder = null;\n"
            "    DocumentBuilderFactory documentBuilderFactory = DocumentBuilderFactory.newInstance();\n"
            "    documentBuilderFactory.setNamespaceAware(true);\n"
            f"{lines}"
            f"    return {ret};\n"
            "  }\n")


def _inline(*config):
    lines = "".join(f"    {c}\n" for c in config)
    return ("  protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n"
            "    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();\n"
            f"{lines}"
            "    DocumentBuilder documentBuilder = f.newDocumentBuilder();\n"
            "    Document d = documentBuilder.parse(req.getInputStream());\n"
            "  }\n")


def _xxe(body):
    return "CWE-611" in cwes(_XML_HEADER + body + "}\n", "java", "W.java")


def test_tomcat_webdav_helper_with_entity_resolver_is_clean():
    # WebdavServlet.getDocumentBuilder(): the resolver decides every entity.
    helper = _helper(
        "documentBuilderFactory.setExpandEntityReferences(false);",
        "documentBuilder = documentBuilderFactory.newDocumentBuilder();",
        "documentBuilder.setEntityResolver(new WebdavResolver(getServletContext()));")
    assert not _xxe(helper + _PARSE_FROM_HELPER)


def test_helper_with_hardened_factory_is_clean():
    helper = _helper(
        'documentBuilderFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
        "documentBuilder = documentBuilderFactory.newDocumentBuilder();")
    assert not _xxe(helper + _PARSE_FROM_HELPER)


@pytest.mark.parametrize("helper", [
    # No hardening at all.
    _helper("documentBuilder = documentBuilderFactory.newDocumentBuilder();"),
    # setExpandEntityReferences(false) alone does not stop XXE.
    _helper("documentBuilderFactory.setExpandEntityReferences(false);",
            "documentBuilder = documentBuilderFactory.newDocumentBuilder();"),
    # A null resolver restores the default (resolving) behaviour.
    _helper("documentBuilder = documentBuilderFactory.newDocumentBuilder();",
            "documentBuilder.setEntityResolver(null);"),
    # Hardened on one path only.
    _helper("documentBuilder = documentBuilderFactory.newDocumentBuilder();",
            'if (System.getenv("STRICT") != null) {',
            "  documentBuilder.setEntityResolver(new WebdavResolver(getServletContext()));",
            "}"),
    # Hardens one builder, returns another.
    _helper("documentBuilder = documentBuilderFactory.newDocumentBuilder();",
            "documentBuilder.setEntityResolver(new WebdavResolver(getServletContext()));",
            ret="documentBuilderFactory.newDocumentBuilder()"),
])
def test_helper_returning_an_unhardened_parser_is_xxe(helper):
    assert _xxe(helper + _PARSE_FROM_HELPER)


@pytest.mark.parametrize("config", [
    ['f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);'],
    ['f.setFeature("http://xml.org/sax/features/external-general-entities", false);'],
    ['f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);'],
    ['f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");'],
])
def test_inline_hardened_factory_is_clean(config):
    assert not _xxe(_inline(*config))


@pytest.mark.parametrize("config", [
    [],
    ['f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);'],
    ['f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);'],
    ['f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "all");'],
    ['if (req.getParameter("strict") != null) {',
     '  f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
     '}'],
])
def test_inline_unhardened_factory_is_xxe(config):
    assert _xxe(_inline(*config))


# ---- Java: catch handlers are branches, throw is not a return value ------
# Handlers used to be lowered in sequence after the try body, and `throw` as
# `return <exception>`: a handler that rethrows ended EVERY path through the
# method, and a helper "returned" its exception object.

def test_tomcat_webdav_helper_in_try_catch_is_clean():
    helper = (
        "  protected DocumentBuilder getDocumentBuilder() throws ServletException {\n"
        "    DocumentBuilder documentBuilder = null;\n"
        "    DocumentBuilderFactory documentBuilderFactory = null;\n"
        "    try {\n"
        "      documentBuilderFactory = DocumentBuilderFactory.newInstance();\n"
        "      documentBuilderFactory.setExpandEntityReferences(false);\n"
        "      documentBuilder = documentBuilderFactory.newDocumentBuilder();\n"
        "      documentBuilder.setEntityResolver(new WebdavResolver(this.getServletContext()));\n"
        "    } catch (ParserConfigurationException e) {\n"
        "      throw new ServletException(\"jaxp failed\");\n"
        "    }\n"
        "    return documentBuilder;\n"
        "  }\n")
    assert not _xxe(helper + _PARSE_FROM_HELPER)
    assert _xxe(helper.replace(
        "      documentBuilder.setEntityResolver(new WebdavResolver(this.getServletContext()));\n", "")
        + _PARSE_FROM_HELPER)


_SERVLET = ("import javax.servlet.http.*;\n"
            "import java.sql.*;\n"
            "class S extends HttpServlet {\n"
            "  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n"
            "    String id = request.getParameter(\"id\");\n"
            "{body}"
            "  }\n"
            "}\n")


def _sqli(body):
    return "CWE-89" in cwes(_SERVLET.replace("{body}", body), "java", "S.java")


def test_sink_after_try_whose_catch_rethrows_is_reached():
    assert _sqli("    int n = 0;\n"
                 "    try {\n"
                 "      n = Integer.parseInt(id);\n"
                 "    } catch (NumberFormatException e) {\n"
                 "      throw new ServletException(\"bad\");\n"
                 "    }\n"
                 "    Statement statement = connection.createStatement();\n"
                 "    statement.executeQuery(\"SELECT * FROM t WHERE id = '\" + id + \"'\");\n")


def test_sink_inside_catch_is_reached():
    assert _sqli("    try {\n"
                 "      helper();\n"
                 "    } catch (Exception e) {\n"
                 "      Statement statement = connection.createStatement();\n"
                 "      statement.executeQuery(\"SELECT * FROM t WHERE id = '\" + id + \"'\");\n"
                 "    }\n")


# ---- a static call on a named class is that class ------------------------

def test_static_getinstance_on_another_class_is_not_a_weak_hash():
    code = ("import org.ietf.jgss.*;\n"
            "class G {\n"
            "  void f() throws Exception {\n"
            "    GSSManager manager = GSSManager.getInstance();\n"
            "    KeyStore ks = KeyStore.getInstance(\"PKCS12\");\n"
            "  }\n"
            "}\n")
    assert "CWE-328" not in cwes(code, "java", "G.java")


@pytest.mark.parametrize("call", [
    'MessageDigest.getInstance("MD5")',
    'java.security.MessageDigest.getInstance("MD5")',
])
def test_weak_messagedigest_still_flagged(call):
    code = ("import java.security.*;\n"
            "class G {\n"
            "  void f() throws Exception {\n"
            f"    MessageDigest md = {call};\n"
            "  }\n"
            "}\n")
    assert "CWE-328" in cwes(code, "java", "G.java")


# ---- JS module bindings: calls are named after the module they come from --

def _route(head, stmt):
    return (APP + head + "app.get('/x', function (req, res) {\n  var c = req.query.c;\n  "
            + stmt + "\n  res.send('ok');\n});\n")


@pytest.mark.parametrize("head,stmt", [
    ("const cp = require('child_process');\n", "cp.exec(c);"),
    ("const childProcess = require('node:child_process');\n", "childProcess.execSync(c);"),
    ("const {exec} = require('child_process');\n", "exec(c);"),
    ("const {spawn: run} = require('child_process');\n", "run(c);"),
    ("import * as cp from 'child_process';\n", "cp.spawn(c);"),
    ("import {execSync as es} from 'child_process';\n", "es(c);"),
])
def test_js_child_process_through_any_binding_is_command_injection(head, stmt):
    assert "CWE-78" in cwes(_route(head, stmt), "javascript", "t.js")


@pytest.mark.parametrize("stmt", [
    "/[a-z]+/.exec(c);",                 # RegExp.prototype.exec
    "var re = /x/;\n  re.exec(c);",
    "const pattern = new RegExp('^a');\n  pattern.exec(c);",
])
def test_js_regex_exec_is_not_command_injection(stmt):
    # A receiver the file declares is a known object, not child_process; an
    # undeclared one (`cp.exec` in a snippet) may be bound elsewhere and still
    # matches by suffix.
    assert "CWE-78" not in cwes(_route("", stmt), "javascript", "t.js")


def test_js_sqlite_exec_is_sql_injection():
    head = "const Database = require('better-sqlite3');\nconst db = new Database('x.db');\n"
    assert "CWE-89" in cwes(_route(head, "db.exec('DELETE FROM t WHERE id = ' + c);"),
                            "javascript", "t.js")


def test_js_division_is_not_a_path_join():
    # chalk ansi-styles: arithmetic on a (library-mode tainted) parameter.
    code = ("module.exports = function (code) {\n"
            "  const remainder = code % 36;\n"
            "  const green = Math.floor(remainder / 6) / 5;\n"
            "  return green;\n"
            "};\n")
    r = FrameScanner(language="javascript", library_mode=True).scan(code, "a.js")
    assert "CWE-22" not in {v.cwe_id for v in r.vulnerabilities}


def test_js_request_timeout_through_bound_self_is_not_code_injection():
    # request.js:813 -- `self` is `var self = this`, a local, not the global.
    code = ("function Request(options) {\n"
            "  var self = this;\n"
            "  var timeout = options.timeout;\n"
            "  self.req.setTimeout(timeout, function () {\n"
            "    self.abort();\n"
            "  });\n"
            "}\n"
            "module.exports = Request;\n")
    r = FrameScanner(language="javascript", library_mode=True).scan(code, "request.js")
    assert "CWE-94" not in {v.cwe_id for v in r.vulnerabilities}


def test_js_declared_names_cover_bindings():
    from frame.sil.frontends.javascript_frontend import JavaScriptFrontend
    fe = JavaScriptFrontend()
    fe.translate("const {a, b: c} = require('m');\n"
                 "function f(x, {y}, z = 1, ...r) { let [p, q] = x; try {} catch (e) {} }\n"
                 "const g = w => w;\nclass K {}\n"
                 "import d, * as ns from 'n';\nimport {h as i} from 'o';\n", "t.js")
    assert {"a", "c", "f", "x", "y", "z", "r", "p", "q", "e", "g", "w", "K",
            "d", "ns", "i"} <= set(fe._declared_names)
    assert "b" not in fe._declared_names and "h" not in fe._declared_names


# ---- JS NoSQL sinks are methods of a MongoDB or Mongoose value, never of a name -------------

def _nosql(head, stmt, library=False):
    if library:
        code = head + "module.exports = function (q) {\n  " + stmt + "\n};\n"
    else:
        code = APP + head + ("app.get('/x', function (req, res) {\n  var q = req.query.q;\n  "
                       + stmt + "\n  res.send('ok');\n});\n")
    r = FrameScanner(language="javascript", library_mode=library).scan(code, "t.js")
    assert not r.errors, r.errors
    return "CWE-943" in {v.cwe_id for v in r.vulnerabilities}


_MONGO = "const { MongoClient } = require('mongodb');\nconst db = new MongoClient('mongodb://h').db('app');\n"


@pytest.mark.parametrize("head,stmt", [
    ("const mongoose = require('mongoose');\nconst User = mongoose.model('User', schema);\n",
     "User.find({name: q});"),
    ("const mongoose = require('mongoose');\nconst User = mongoose.model('User', schema);\n",
     "User.findOne({name: q}, function (err, u) {});"),
    ("const mongoose = require('mongoose');\nconst User = mongoose.model('User', schema);\n",
     "User.where(q).sort('name').find({ role: q });"),
    (_MONGO, "db.collection('users').find({name: q});"),
    (_MONGO, "const users = db.collection('users');\n  users.deleteMany({name: q});"),
    (_MONGO, "db.collection('u').updateOne({a: 1}, {$set: {b: q}});"),
])
def test_js_nosql_on_database_handles_is_reported(head, stmt):
    assert _nosql(head, stmt)


@pytest.mark.parametrize("head,stmt", [
    # Nothing in the file says what these are: a module of the project scanned alone, a name
    # nothing binds, a class's own method named `find`.
    ("const User = require('./models/user');\n", "User.find({name: q});"),
    ("", "db.collection('users').find({name: q});"),
    ("", "Model.where(q);"),
    ("class Repo { find(x) { return x; } }\nconst repo = new Repo();\n", "repo.find({name: q});"),
])
def test_js_nosql_needs_evidence_of_the_value(head, stmt):
    assert not _nosql(head, stmt)


def test_js_mongoose_model_another_file_exports(tmp_path):
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "user.js").write_text(
        "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('User', new mongoose.Schema({}));\n")
    (tmp_path / "app.js").write_text(
        APP + "const User = require('./models/user');\n"
        "app.get('/x', async (req, res) => { res.json(await User.find({ name: req.query.q })); });\n")
    results = FrameScanner(verify=False).scan_directory(str(tmp_path), None)
    assert "CWE-943" in {v.cwe_id for r in results for v in r.vulnerabilities}


def test_js_legacy_mongo_connect_callback_hands_in_the_db():
    code = (APP + "const MongoClient = require('mongodb').MongoClient;\n"
            "MongoClient.connect('mongodb://h/app', function (err, db) {\n"
            "  app.get('/x', function (req, res) { db.collection('u').findOne({ name: req.query.q }, () => {}); });\n"
            "});\n")
    assert "CWE-943" in {v.cwe_id for v in FrameScanner(language="javascript", verify=False).scan(code, "t.js").vulnerabilities}


@pytest.mark.parametrize("head,stmt", [
    # Hashes from the crypto core module (request.js, uuid).
    ("const crypto = require('crypto');\n", "crypto.createHash('md5').update(q).digest('hex');"),
    ("const crypto = require('crypto');\n", "var h = crypto.createHash('sha1');\n  h.update(q);"),
    ("import { createHash } from 'crypto';\n", "createHash('md5').update(q).digest();"),
    # Arrays, strings, maps, local objects.
    ("", "var xs = [1, 2];\n  xs.find(function (x) { return x === q; });"),
    ("", "items.find(x => x.id === q);"),
    ("", "var parts = q.split(',');\n  parts.find(q);"),
    ("", "var m = new Map();\n  m.remove(q);"),
    ("", "var tasks = {queue: new DLL()};\n  tasks.queue.remove(q);"),
    # In-memory utility library, and calls without a receiver (lodash core,
    # multer's `remove` parameter).
    ("const _ = require('lodash');\n", "_.find(list, {name: q});"),
    ("", "find(list, q);"),
])
def test_js_nosql_names_on_other_values_are_not_sinks(head, stmt):
    assert not _nosql(head, stmt)


def test_js_library_queue_remove_is_not_nosql():
    # async internal/queue.js: q._tasks is a DLL, testFn a library parameter.
    assert not _nosql("", "var q2 = { _tasks: new DLL() };\n  q2._tasks.remove(q);", library=True)
    assert not _nosql("", "remove(q, function () {});", library=True)


def test_js_assigning_a_function_named_like_a_db_method_is_not_a_sink():
    # lodash.js: `lodash.find = find;` installs a method, it queries nothing.
    code = ("function find(collection, predicate) {\n"
            "  return collection.filter(predicate)[0];\n"
            "}\n"
            "module.exports = function (lodash) {\n"
            "  lodash.find = find;\n"
            "  return lodash;\n"
            "};\n")
    r = FrameScanner(language="javascript", library_mode=True).scan(code, "l.js")
    assert "CWE-943" not in {v.cwe_id for v in r.vulnerabilities}


def test_js_lexical_scope_resolves_shadowed_names():
    # The bundled async.js declares `q` in many functions; each use resolves
    # to its own scope's `var q = { _tasks: new DLL() }`.
    code = (_MONGO + "function a(x) {\n"
            "  var q = db.collection('jobs');\n"
            "  q.remove(x);\n"
            "}\n"
            "function b(x) {\n"
            "  var q = { _tasks: new DLL() };\n"
            "  q._tasks.remove(x);\n"
            "}\n"
            "module.exports = { a: a, b: b };\n")
    r = FrameScanner(language="javascript", library_mode=True).scan(code, "s.js")
    lines = {v.line for v in r.vulnerabilities if v.cwe_id == "CWE-943"}
    assert 5 in lines and 9 not in lines


def test_the_javascript_type_model_is_data_and_strict(tmp_path):
    from frame.sil.specs import javascript_types
    model = javascript_types.load()
    assert "crypto" in model.node_core_modules and model.factories["JSON.parse"] == "Object"
    bad = tmp_path / "javascript-types.toml"
    bad.write_text(javascript_types.PATH.read_text().replace("array_to_array", "arrays"))
    with pytest.raises(ValueError, match=r"\[methods\]"):
        javascript_types.load(bad)


@pytest.mark.parametrize("stmt, cwe, flagged", [
    ("const h = ctx.request.get(ctx.query.h);", "CWE-918", False),     # Koa's header getter, no HTTP client
    ("svc.fs.readFile(ctx.query.p, () => {});", "CWE-22", False),      # a member called fs, not the module
    ("require('fs').readFile(ctx.query.p, () => {});", "CWE-22", True),
    ("window.document.write(ctx.query.p);", "CWE-79", True),           # a runtime global behind its qualifier
])
def test_js_module_rows_match_the_module_binding_only(stmt, cwe, flagged):
    code = ("const Koa = require('koa');\nconst app = new Koa();\nconst svc = { fs: null };\n"
            "app.use(async (ctx) => {\n  " + stmt + "\n  ctx.body = 'ok';\n});\n")
    found = {v.cwe_id for v in FrameScanner(language="javascript", verify=False).scan(code, "a.js").vulnerabilities}
    assert (cwe in found) == flagged
