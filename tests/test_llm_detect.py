"""Tests for the optional LLM detection pass (no network -- stubbed transport)."""

import json

from frame.sil.llm_triage import TriageConfig, LLMTriageClient
from frame.sil.llm_detect import detect_in_file, is_detection_candidate, _numbered


SRC = ("const db = require('mysql').createPool({});\n"
       "app.get('/x', (req, res) => {\n"
       "  const id = req.query.id;\n"
       "  db.query('SELECT * FROM u WHERE id=' + id);\n"
       "});\n")


def _client(findings, reasoning="analyzed"):
    # A compliant response carries top-level `reasoning` (schema-required), so an empty
    # findings list reads as "analyzed, nothing found" -- not retried.
    def call_fn(messages):
        return json.dumps({"reasoning": reasoning, "findings": findings})
    return LLMTriageClient(TriageConfig(base_url="x", model="m"), call_fn=call_fn)


def _counting_client(responses):
    """Returns the scripted response bodies in order (last one repeats); counts calls."""
    state = {"n": 0}
    def call_fn(messages):
        i = min(state["n"], len(responses) - 1)
        state["n"] += 1
        return responses[i]
    c = LLMTriageClient(TriageConfig(base_url="x", model="m"), call_fn=call_fn)
    return c, state


def test_detects_and_labels():
    c = _client([{"reasoning": "user id concatenated into SQL", "cwe": "CWE-89",
                  "line": 3, "type": "sql_injection", "confidence": 0.9}])
    vs = detect_in_file(SRC, "javascript", "x.js", TriageConfig(), c)
    assert len(vs) == 1
    v = vs[0]
    assert v.cwe_id == "CWE-89" and v.line == 3
    assert v.source_var == "llm_detect"           # separate tier
    assert v.confidence <= 0.85                    # capped below symbolic
    assert v.description.startswith("[LLM-detected]")


def test_empty_findings():
    assert detect_in_file(SRC, "javascript", "x.js", TriageConfig(), _client([])) == []


def test_compliant_empty_is_not_retried():
    # A compliant {"reasoning": ..., "findings": []} means the model analyzed and found
    # nothing: exactly one call, no wasteful retries on a clean file.
    c, state = _counting_client([json.dumps({"reasoning": "nothing here", "findings": []})])
    assert detect_in_file(SRC, "javascript", "x.js", TriageConfig(json_mode="json_schema"), c) == []
    assert state["n"] == 1


def test_non_engaged_empty_is_retried_and_recovers():
    # A bare {"findings": []} with no reasoning = endpoint ignored the format (did not
    # engage); retry recovers the real finding on a reroute.
    good = json.dumps({"reasoning": "sql", "findings": [
        {"reasoning": "concat", "cwe": "CWE-89", "line": 3, "type": "sql_injection", "confidence": 0.9}]})
    c, state = _counting_client(['{"findings": []}', good])
    vs = detect_in_file(SRC, "javascript", "x.js", TriageConfig(json_mode="json_schema"), c)
    assert len(vs) == 1 and vs[0].cwe_id == "CWE-89"
    assert state["n"] == 2


def test_non_engaged_empty_retry_is_bounded():
    # A persistently non-engaged endpoint stops after the retry budget (1 + _DETECT_EMPTY_RETRIES),
    # never loops forever.
    from frame.sil.llm_detect import _DETECT_EMPTY_RETRIES
    c, state = _counting_client(['{"findings": []}'])
    assert detect_in_file(SRC, "javascript", "x.js", TriageConfig(json_mode="json_schema"), c) == []
    assert state["n"] == _DETECT_EMPTY_RETRIES + 1


def test_finding_without_cwe_is_dropped():
    # No mappable CWE -> not emitted (avoids untyped noise).
    c = _client([{"reasoning": "maybe", "line": 3, "type": "unknown"}])
    assert detect_in_file(SRC, "javascript", "x.js", TriageConfig(), c) == []


def test_transport_error_raises_not_empty():
    # A transport failure must NOT masquerade as "no vulnerabilities": detection
    # raises LLMUnavailableError so the caller knows the scan could not run.
    import pytest
    from frame.sil.llm_client import LLMUnavailableError
    def boom(messages):
        raise OSError("down")
    c = LLMTriageClient(TriageConfig(base_url="x", model="m", agent_retries=0), call_fn=boom)
    with pytest.raises(LLMUnavailableError):
        detect_in_file(SRC, "javascript", "x.js", TriageConfig(agent_retries=0), c)


def _js_program(src):
    from frame.sil.frontends.javascript_frontend import JavaScriptFrontend
    return JavaScriptFrontend().translate(src, "x.js")


def test_candidate_selection():
    """A file is a candidate when its program has a source or a sink (from the specs and packs), or
    a call the engine could not type whose method a built-in pack makes a sink: `db.query(...)` on
    a value of unknown origin is for the model to read (it never becomes a finding by itself)."""
    handler = "const app = require('express')();\napp.get('/x', (req, res) => { const x = req.query.id; });"
    for src, want in ((handler, True), ("const { Pool } = require('pg');\nconst db = new Pool();\ndb.query(stuff);", True),
                      ("db.query(stuff);", True),
                      ("models.sequelize.query(`SELECT * FROM Users WHERE email = '${email}'`);", True),
                      ("stats.compute(stuff);", False),
                      ("const total = a + b;", False)):
        assert is_detection_candidate(src, False, _js_program(src)) is want, src
    # anything the symbolic pass already flagged is a candidate, and so is an untranslated file
    assert is_detection_candidate("const total = a + b;", True, _js_program("const total = a + b;")) is True
    assert is_detection_candidate("whatever", False, None) is True


def test_sink_grounding():
    from frame.sil.llm_detect import is_sink_grounded
    sinks = [(5, "sql"), (20, "html")]
    assert is_sink_grounded("CWE-89", 5, sinks) is True          # sql sink at line
    assert is_sink_grounded("CWE-89", 6, sinks, window=3) is True  # within window
    assert is_sink_grounded("CWE-89", 50, sinks) is False        # no sink near
    assert is_sink_grounded("CWE-79", 5, sinks) is False         # wrong kind at line
    assert is_sink_grounded("CWE-209", 5, sinks) is False        # CWE with no sink model


def test_agentic_tool_loop(tmp_path):
    from frame.sil.llm_detect import detect_agentic
    (tmp_path / "helper.js").write_text("const cp=require('child_process'); cp.exec(cmd)")
    calls = {"n": 0}
    def fake_chat(messages, tools=None):
        calls["n"] += 1
        if calls["n"] == 1:                      # first: model calls a tool
            return {"content": "", "tool_calls": [
                {"id": "t1", "function": {"name": "read_file",
                                          "arguments": '{"path": "helper.js"}'}}]}
        return {"content": json.dumps({"findings": [                 # then: reports
            {"cwe": "CWE-78", "line": 3, "type": "command_injection",
             "reasoning": "cmd flows cross-file to cp.exec", "confidence": 0.9}]})}
    cfg = TriageConfig(base_url="x", model="m", repo_root=str(tmp_path))
    c = LLMTriageClient(cfg)
    c.chat_raw = fake_chat
    vs = detect_agentic("app.get('/x',(req,res)=>helper.run(req.query.cmd))",
                        "javascript", "h.js", cfg, c)
    assert calls["n"] == 2                        # one tool round, then answer
    assert len(vs) == 1 and vs[0].cwe_id == "CWE-78"


def test_exec_tool_and_path_safety(tmp_path):
    from frame.sil.llm_detect import _exec_tool, _safe_path
    (tmp_path / "a.js").write_text("secret-content")
    assert _exec_tool("read_file", {"path": "a.js"}, str(tmp_path)) == "secret-content"
    assert "ERROR" in _exec_tool("read_file", {"path": "../../etc/passwd"}, str(tmp_path))
    assert _safe_path(str(tmp_path), "../escape") is None       # no repo escape
    assert _safe_path(str(tmp_path), "a.js") is not None


def test_numbered_truncates():
    big = "\n".join(f"line{i}" for i in range(1000))
    out = _numbered(big, 200)
    assert "truncated" in out and len(out) < 400


def test_cross_file_grounded():
    from frame.sil.llm_detect import cross_file_grounded
    assert cross_file_grounded("CWE-78", {"shell", "html"}) is True   # cmd sink in explored file
    assert cross_file_grounded("CWE-89", {"html"}) is False           # no sql sink explored
    assert cross_file_grounded("CWE-209", {"sql"}) is False           # CWE with no sink model
