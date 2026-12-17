"""HF Session-Trace (STS-Format) persistence for Frame's agent loops (frame/sil/llm_trace.py).

Every message is appended and flushed as it appears (durable to a crash), in the Hub's
STS-Format; the trace reads back for resume; per-call timing/usage is logged to a sidecar;
local paths are redacted. No network."""

import json
import os

from frame.sil.llm_trace import (
    message_to_stf, stf_to_message, read_stf, TraceWriter, _default_redactor)
from frame.sil.llm_client import LLMClient, LLMConfig
from frame.sil.llm_agent import run_agent


def test_message_conversion_round_trip():
    msg = {"role": "assistant", "content": "hi",
           "tool_calls": [{"id": "t1", "type": "function",
                           "function": {"name": "grep", "arguments": '{"pattern":"x"}'}}],
           "reasoning_content": "thinking"}
    stf = message_to_stf(msg)
    assert stf["toolCalls"][0]["id"] == "t1"
    assert stf["toolCalls"][0]["function"]["arguments"] == '{"pattern":"x"}'  # JSON string
    assert stf["reasoningContent"] == "thinking"
    back = stf_to_message(stf)
    assert back["tool_calls"][0]["function"]["name"] == "grep"
    assert back["reasoning_content"] == "thinking"


def test_tool_result_shape():
    stf = message_to_stf({"role": "tool", "tool_call_id": "t1", "content": "result"})
    assert stf["role"] == "tool" and stf["toolCallId"] == "t1" and stf["content"] == "result"


def test_writer_header_and_append_then_read_back(tmp_path):
    p = str(tmp_path / "trace.jsonl")
    w = TraceWriter(p, session_id="s1", name="demo")
    assert not w.resumed
    w.start()
    w.append_message({"role": "system", "content": "sys"})
    w.append_message({"role": "user", "content": "do it"})
    w.append_message({"role": "assistant", "content": "",
                      "tool_calls": [{"id": "t1", "function": {"name": "f", "arguments": "{}"}}]})
    w.append_message({"role": "tool", "tool_call_id": "t1", "content": "out"})
    # First line is the session header; the rest are messages.
    lines = [json.loads(ln) for ln in open(p)]
    assert lines[0] == {"type": "session", "harness": "frame", "id": "s1", "name": "demo"}
    assert all(ln["type"] == "message" for ln in lines[1:])
    header, msgs = read_stf(p)
    assert header["id"] == "s1"
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "tool"]
    assert msgs[2]["tool_calls"][0]["id"] == "t1"
    assert msgs[3]["tool_call_id"] == "t1"


def test_resume_does_not_rewrite_header(tmp_path):
    p = str(tmp_path / "t.jsonl")
    w1 = TraceWriter(p, "s1"); w1.start(); w1.append_message({"role": "user", "content": "a"})
    w2 = TraceWriter(p, "s1")
    assert w2.resumed
    w2.start()                       # must NOT add a second header
    w2.append_message({"role": "assistant", "content": "b"})
    headers = [json.loads(ln) for ln in open(p) if json.loads(ln).get("type") == "session"]
    assert len(headers) == 1
    _, msgs = read_stf(p)
    assert [m["content"] for m in msgs] == ["a", "b"]


def test_truncated_last_line_is_skipped(tmp_path):
    # A hard kill can leave a half-written final line; read_stf must tolerate it.
    p = str(tmp_path / "t.jsonl")
    w = TraceWriter(p, "s1"); w.start(); w.append_message({"role": "user", "content": "ok"})
    with open(p, "a") as fh:
        fh.write('{"type":"message","message":{"role":"assist')   # truncated, no newline
    _, msgs = read_stf(p)
    assert [m["content"] for m in msgs] == ["ok"]


def test_redaction_scrubs_home(tmp_path):
    redact = _default_redactor()
    home = os.path.expanduser("~")
    assert redact(f"error at {home}/secret/app.py") == "error at ~/secret/app.py"


def test_usage_record_parses_tokens():
    resp = {"usage": {"prompt_tokens": 1000, "completion_tokens": 50,
                      "prompt_tokens_details": {"cached_tokens": 800},
                      "completion_tokens_details": {"reasoning_tokens": 20}, "cost": 0.01}}
    rec = LLMClient._usage_record(resp, 1.5, 0)
    assert rec["prompt_tokens"] == 1000 and rec["cached_tokens"] == 800
    assert rec["completion_tokens"] == 50 and rec["reasoning_tokens"] == 20
    assert rec["cost"] == 0.01 and rec["status"] == "ok"


def test_run_agent_writes_a_durable_trace(tmp_path):
    c = LLMClient(LLMConfig(base_url="x", model="m"))
    seq = {"i": 0}
    script = [
        {"content": "", "tool_calls": [{"id": "1", "function": {"name": "look", "arguments": "{}"}}]},
        {"content": "done", "tool_calls": []},
    ]
    def chat(messages, tools=None):
        c.last_call = {"status": "ok", "latency_s": 0.5, "prompt_tokens": 10, "cached_tokens": 5}
        m = script[min(seq["i"], len(script) - 1)]; seq["i"] += 1
        return m
    c.chat_raw = chat
    p = str(tmp_path / "run.jsonl")
    w = TraceWriter(p, "run1", name="t")
    res = run_agent([{"role": "system", "content": "s"}, {"role": "user", "content": "go"}],
                    c, tools=[], exec_tool=lambda n, a: "looked",
                    max_steps=5, finalize=lambda s: s, trace=w)
    assert res.result == "done"
    _, msgs = read_stf(p)
    roles = [m["role"] for m in msgs]
    # system, user (initial), assistant(tool_call), tool(result), assistant(final)
    assert roles == ["system", "user", "assistant", "tool", "assistant"]
    # per-call timing sidecar was written
    calls = [json.loads(ln) for ln in open(p + ".calls.jsonl")]
    assert calls and calls[0]["cached_tokens"] == 5


def test_run_agent_records_tools_and_model_in_the_header(tmp_path):
    # The tools sent to the model and the served model name are written into the session
    # header by run_agent, so the prompt the model saw is reconstructable from the trace
    # alone (covers every run_agent caller: detect, triage, exploit, the hunt and its units).
    c = LLMClient(LLMConfig(base_url="x", model="haiku-test"))
    def chat(messages, tools=None):
        c.last_call = {"status": "ok"}
        return {"content": "done", "tool_calls": []}
    c.chat_raw = chat
    sent_tools = [
        {"type": "function", "function": {"name": "read_file", "description": "read",
                                          "parameters": {"type": "object", "properties": {}}}},
        {"type": "function", "function": {"name": "grep", "description": "search",
                                          "parameters": {"type": "object", "properties": {}}}},
    ]
    p = str(tmp_path / "hdr.jsonl")
    run_agent([{"role": "user", "content": "go"}], c, tools=sent_tools,
              exec_tool=lambda n, a: "", max_steps=3, finalize=lambda s: s,
              trace=TraceWriter(p, "s1", name="unit"))
    header, _ = read_stf(p)
    assert header["model"] == "haiku-test"
    assert header["tools"] == sent_tools                       # recorded exactly as sent
    assert [t["function"]["name"] for t in header["tools"]] == ["read_file", "grep"]


def test_start_omits_tools_and_model_when_absent_and_old_traces_resume(tmp_path):
    # No tools/model supplied: the header carries neither key, so it is identical to the
    # headers older traces already on disk were written with (back-compat), and read_stf
    # reads them the same way.
    p = str(tmp_path / "bare.jsonl")
    w = TraceWriter(p, "s1", name="d"); w.start()
    header, _ = read_stf(p)
    assert header == {"type": "session", "harness": "frame", "id": "s1", "name": "d"}
    # an old trace that lacks the keys is still resumable: start() on a resume adds nothing,
    # even when tools/model are now passed, so the recorded header is left untouched.
    w.append_message({"role": "user", "content": "a"})
    w2 = TraceWriter(p, "s1")
    assert w2.resumed
    w2.start(tools=[{"type": "function", "function": {"name": "x"}}], model="m")
    header2, msgs = read_stf(p)
    assert "tools" not in header2 and "model" not in header2 and len(msgs) == 1


def test_reasoning_content_reaches_the_trace(tmp_path):
    # Regression: run_agent rebuilds each assistant turn; it must carry reasoning_content (the
    # summarized thinking) through to the trace, not only anthropic_content. Before the fix,
    # the trace held the thinking block but no reasoningContent, so every trace read empty.
    c = LLMClient(LLMConfig(base_url="x", model="m"))
    seq = {"i": 0}
    script = [
        {"content": "", "reasoning_content": "Inspect the sink first.",
         "anthropic_content": [{"type": "thinking", "thinking": "Inspect the sink first.",
                                "signature": "S1"},
                               {"type": "tool_use", "id": "1", "name": "look", "input": {}}],
         "tool_calls": [{"id": "1", "function": {"name": "look", "arguments": "{}"}}]},
        {"content": "done", "reasoning_content": "The flow is confirmed.", "tool_calls": []},
    ]
    def chat(messages, tools=None):
        c.last_call = {"status": "ok", "prompt_tokens": 10}
        m = script[min(seq["i"], len(script) - 1)]; seq["i"] += 1
        return m
    c.chat_raw = chat
    p = str(tmp_path / "reason.jsonl")
    run_agent([{"role": "system", "content": "s"}, {"role": "user", "content": "go"}],
              c, tools=[], exec_tool=lambda n, a: "looked", max_steps=5,
              finalize=lambda s: s, trace=TraceWriter(p, "r"))
    _, msgs = read_stf(p)
    reasoning = [m.get("reasoning_content") for m in msgs if m["role"] == "assistant"]
    assert reasoning == ["Inspect the sink first.", "The flow is confirmed."]
    # and it is serialized under the STS key the Hub reads
    raw = [json.loads(ln) for ln in open(p) if ln.strip()]
    asst = [o["message"] for o in raw if o.get("type") == "message" and o["message"]["role"] == "assistant"]
    assert all(m.get("reasoningContent") for m in asst)


# ---- offline deterministic replay ----------------------------------------------

def test_replay_client_reproduces_a_recorded_run(tmp_path):
    from frame.sil.llm_trace import ReplayClient
    # 1) record a run with a scripted client.
    c = LLMClient(LLMConfig(base_url="x", model="m"))
    seq = {"i": 0}
    script = [
        {"content": "", "tool_calls": [{"id": "1", "function": {"name": "look", "arguments": "{}"}}]},
        {"content": "FINAL", "tool_calls": []},
    ]
    def chat(messages, tools=None):
        m = script[min(seq["i"], len(script) - 1)]; seq["i"] += 1
        return m
    c.chat_raw = chat
    p = str(tmp_path / "rec.jsonl")
    tool_calls_made = []
    def exec_tool(name, args):
        tool_calls_made.append(name)
        return "observed"
    res1 = run_agent([{"role": "system", "content": "s"}, {"role": "user", "content": "go"}],
                     c, tools=[], exec_tool=exec_tool, max_steps=5,
                     finalize=lambda s: s, trace=TraceWriter(p, "rec"))
    assert res1.result == "FINAL" and tool_calls_made == ["look"]

    # 2) replay from the trace: no model, tools re-run, same result.
    replayed_tools = []
    res2 = run_agent([{"role": "system", "content": "s"}, {"role": "user", "content": "go"}],
                     ReplayClient(p), tools=[],
                     exec_tool=lambda n, a: replayed_tools.append(n) or "observed",
                     max_steps=5, finalize=lambda s: s)
    assert res2.result == "FINAL"            # deterministic, no model call
    assert replayed_tools == ["look"]        # the tool re-ran against the same model decision


def test_list_content_is_flattened_to_a_string(tmp_path):
    # STS requires content to be a string; a provider turn may carry a list of blocks
    # (Anthropic cache-breakpoint text). message_to_stf must join them, else the Hub reader
    # rejects the whole file and drops every tool-calling assistant turn.
    stf = message_to_stf({"role": "user", "content": [
        {"type": "text", "text": "APPLICATION PROFILE"},
        {"type": "text", "text": "line two", "cache_control": {"type": "ephemeral"}}]})
    assert stf["content"] == "APPLICATION PROFILE\nline two"
    assert isinstance(stf["content"], str)
    # and it round-trips for resume
    back = stf_to_message(stf)
    assert back["role"] == "user" and back["content"] == "APPLICATION PROFILE\nline two"


def test_redaction_covers_list_content_reasoning_and_tool_arguments(tmp_path):
    p = str(tmp_path / "red.jsonl")
    w = TraceWriter(p, "r", redactor=lambda s: s.replace("SECRET123", "<REDACTED>"))
    w.append_message({"role": "user", "content": [
        {"type": "text", "text": "profile with SECRET123 inside a block"}]})
    w.append_message({"role": "assistant", "content": "ok",
                      "reasoning_content": "thinking about SECRET123",
                      "tool_calls": [{"id": "1", "function": {
                          "name": "read_file", "arguments": '{"path": "/x/SECRET123/f"}'}}]})
    _, msgs = read_stf(p)
    user, asst = msgs[0], msgs[1]
    assert "SECRET123" not in user["content"] and "<REDACTED>" in user["content"]
    assert "SECRET123" not in asst["reasoning_content"]
    args = asst["tool_calls"][0]["function"]["arguments"]
    assert "SECRET123" not in args
    assert json.loads(args) == {"path": "/x/<REDACTED>/f"}     # still valid JSON


def test_tool_arguments_redaction_keeps_valid_json_when_redactor_would_break_it(tmp_path):
    p = str(tmp_path / "red2.jsonl")
    # a redactor that inserts a quote would break JSON -> the original (valid) is kept
    w = TraceWriter(p, "r", redactor=lambda s: s.replace("AAA", '"'))
    w.append_message({"role": "assistant", "content": "",
                      "tool_calls": [{"id": "1", "function": {
                          "name": "f", "arguments": '{"k": "AAA"}'}}]})
    _, msgs = read_stf(p)
    args = msgs[0]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(args) == {"k": "AAA"}        # kept valid, not corrupted


# ---- OpenAI-path reasoning: into the trace, never back onto the wire ------------

import http.server as _http
import threading as _thr


def _openai_stub(script, stream=False):
    """A minimal OpenAI /chat/completions stub that records each request body and replays
    `script` (one assistant message per turn). Returns (port, server, requests)."""
    requests: list = []

    class H(_http.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            requests.append(body)
            msg = script[min(len(requests) - 1, len(script) - 1)]
            if stream:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                chunks = []
                if msg.get("reasoning_content"):
                    chunks.append({"choices": [{"delta": {"reasoning_content": msg["reasoning_content"]}}]})
                if msg.get("reasoning"):
                    chunks.append({"choices": [{"delta": {"reasoning": msg["reasoning"]}}]})
                if msg.get("content"):
                    chunks.append({"choices": [{"delta": {"content": msg["content"]}}]})
                for j, tc in enumerate(msg.get("tool_calls") or []):
                    chunks.append({"choices": [{"delta": {"tool_calls": [
                        {"index": j, "id": tc["id"], "function": tc["function"]}]}}]})
                fr = "tool_calls" if msg.get("tool_calls") else "stop"
                chunks.append({"choices": [{"delta": {}, "finish_reason": fr}],
                               "usage": {"prompt_tokens": 10, "completion_tokens": 5}})
                for ch in chunks:
                    self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode())
                self.wfile.write(b"data: [DONE]\n\n")
            else:
                out = {"choices": [{"message": msg, "finish_reason":
                                    "tool_calls" if msg.get("tool_calls") else "stop"}],
                       "usage": {"prompt_tokens": 10, "completion_tokens": 5}}
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    srv = _http.HTTPServer(("127.0.0.1", 0), H)
    _thr.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1], srv, requests


def _drive_openai(tmp_path, script, stream=False):
    port, srv, requests = _openai_stub(script, stream=stream)
    try:
        cfg = LLMConfig(base_url=f"http://127.0.0.1:{port}/v1", api_key="x", model="m",
                        stream=stream)
        c = LLMClient(cfg)
        p = str(tmp_path / "o.jsonl")
        run_agent([{"role": "system", "content": "s"}, {"role": "user", "content": "go"}],
                  c, tools=[], exec_tool=lambda n, a: "looked", max_steps=5,
                  finalize=lambda s: s, trace=TraceWriter(p, "o"))
        _, msgs = read_stf(p)
        return msgs, requests
    finally:
        srv.shutdown()


_TOOL_TURN = {"content": "", "tool_calls": [
    {"id": "1", "type": "function", "function": {"name": "look", "arguments": "{}"}}]}


def test_openai_path_reasoning_reaches_trace_and_is_stripped_from_the_request(tmp_path):
    script = [dict(_TOOL_TURN, reasoning_content="first thought"),
              {"content": "done", "reasoning_content": "final thought", "tool_calls": []}]
    msgs, requests = _drive_openai(tmp_path, script)
    reasoning = [m.get("reasoning_content") for m in msgs if m["role"] == "assistant"]
    assert reasoning == ["first thought", "final thought"]          # into the trace
    # the SECOND request carries the first assistant turn back -- with NO reasoning field
    assert len(requests) >= 2
    for m in requests[1]["messages"]:
        assert "reasoning_content" not in m and "reasoning" not in m
        assert "anthropic_content" not in m


def test_openai_path_bare_reasoning_key_reaches_the_trace(tmp_path):
    # a provider that returns bare `reasoning` (not reasoning_content) must still be captured
    script = [dict(_TOOL_TURN, reasoning="bare one"),
              {"content": "done", "reasoning": "bare two", "tool_calls": []}]
    msgs, requests = _drive_openai(tmp_path, script)
    reasoning = [m.get("reasoning_content") for m in msgs if m["role"] == "assistant"]
    assert reasoning == ["bare one", "bare two"]          # normalised to reasoning_content
    for m in requests[1]["messages"]:
        assert "reasoning" not in m and "reasoning_content" not in m


def test_openai_streaming_collects_reasoning_into_the_trace(tmp_path):
    script = [dict(_TOOL_TURN, reasoning_content="streamed thought"),
              {"content": "done", "reasoning_content": "streamed final", "tool_calls": []}]
    msgs, requests = _drive_openai(tmp_path, script, stream=True)
    reasoning = [m.get("reasoning_content") for m in msgs if m["role"] == "assistant"]
    assert reasoning == ["streamed thought", "streamed final"]
    for m in requests[1]["messages"]:
        assert "reasoning_content" not in m and "reasoning" not in m
