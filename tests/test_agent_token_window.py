"""Token-aware compaction: an agent on a small-window endpoint never sends a prompt over the
window, the window comes from config or GET /models, and the Messages API path is unchanged."""

import json

from frame.sil.llm_agent import _TokenGauge, _prompt_chars, run_agent
from frame.sil.llm_client import LLMClient, LLMConfig

TOOLS = [{"type": "function", "function": {
    "name": "read_file", "description": "read a file " * 200,
    "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}}}]


class _WindowClient:
    """An OpenAI-shaped endpoint with a fixed window that tokenises code at 2.3 characters a
    token (tool schemas included) and rejects a prompt that does not fit, like vLLM."""

    def __init__(self, window, max_tokens=2048, server_compacts=False, known=True):
        self.config = LLMConfig(base_url="x", model="m", agent_max_tokens=max_tokens)
        self.window, self.known, self.server_compacts = window, known, server_compacts
        self.sent, self.rejected, self.last_call, self.n = [], 0, {}, 0

    def context_window(self):
        return self.window if self.known else None

    def _tokens(self, messages, tools):
        return int((_prompt_chars(messages) + len(json.dumps(tools or []))) / 2.3)

    def chat_raw(self, messages, tools=None):
        t = self._tokens(messages, tools)
        self.sent.append(t)
        if t + self.config.agent_max_tokens > self.window:
            self.rejected += 1
            self.last_call = {"status": "error", "error": "HTTP 400"}
            return None
        self.n += 1
        self.last_call = {"status": "ok", "prompt_tokens": t}
        return {"content": "", "tool_calls": [{"id": str(self.n), "function": {
            "name": "read_file", "arguments": json.dumps({"path": f"f{self.n}.py"})}}]}


def _big_file(name, args):
    return "x = {'k': [1, 2, 3]}\n" * 700          # ~14,000 characters of code a call


def _run(client, max_steps=60, **kw):
    msgs = [{"role": "system", "content": "SYSTEM " * 300}, {"role": "user", "content": "TASK"}]
    return run_agent(msgs, client, tools=TOOLS, exec_tool=_big_file, max_steps=max_steps,
                     finalize=lambda c: c, max_tool_output=20000, **kw)


def test_small_window_never_overflows_even_with_a_large_char_budget():
    c = _WindowClient(window=65536)
    res = _run(c, compact_at_chars=150000)          # the setting that overflowed a 64K window
    assert c.rejected == 0
    assert max(c.sent) + 2048 <= 65536
    assert res.stop == "budget"                     # ran to the step limit, no transport error


def test_compaction_is_rare_and_large_under_the_window():
    c = _WindowClient(window=65536)
    _run(c)
    drops = [i for i, (a, b) in enumerate(zip(c.sent, c.sent[1:])) if b < a]
    assert drops
    assert all(b - a >= 3 for a, b in zip(drops, drops[1:]))    # never every turn
    assert all(c.sent[i] - c.sent[i + 1] >= 65536 * 0.7 * 0.3 for i in drops)   # large
    assert max(c.sent) <= int(65536 * 0.7) + 7000   # compacted near 70%, not at the edge


def test_unknown_window_falls_back_to_the_char_budget():
    c = _WindowClient(window=10 ** 9, known=False)
    _run(c, compact_at_chars=150000)
    assert max(c.sent) > 65536 * 0.7 * 0.5          # nothing token-based shrank it early
    assert max(c.sent) < 150000 / 2.3 + 8000        # the char budget still bounds it


def test_server_compacting_endpoint_history_is_never_rewritten():
    c = _WindowClient(window=30000, max_tokens=0, server_compacts=True)
    c.window = 10 ** 9                              # the endpoint accepts everything ...
    c.context_window = lambda: 30000                # ... but reports a window that would force a rewrite
    res = _run(c, compact_at_chars=50000, max_steps=20)
    assert c.rejected == 0
    assert all("elided" not in str(m.get("content")) for m in res.transcript)
    assert max(c.sent) > 30000


def test_gauge_anchors_on_measured_prompt_tokens():
    g = _TokenGauge(65536, 2048, TOOLS)
    before = g.tokens(10000)
    assert before == int((10000 + g.tool_chars) / 2.5)
    g.note({"status": "ok", "prompt_tokens": 9000}, 10000)
    assert g.tokens(10000) == 9000
    assert g.tokens(12500) == 10000                 # added text at 2.5 chars a token
    assert g.tokens(5000) < 9000                    # removed text at the measured rate
    g.note({"status": "error"}, 99999)              # a failed call leaves the anchor
    assert g.tokens(10000) == 9000


def test_window_from_config_wins_and_skips_the_probe():
    c = LLMClient(LLMConfig(base_url="http://127.0.0.1:9", model="m", context_window=32768))
    assert c.context_window() == 32768


def test_window_from_models_listing():
    w = LLMClient._window_from_models
    assert w({"data": [{"id": "a", "context_window": 1000},
                       {"id": "m", "context_length": 65536}]}, "m") == 65536
    assert w({"data": [{"id": "m", "max_model_len": 32768}]}, "m") == 32768          # vLLM
    assert w({"data": [{"id": "m", "top_provider": {"context_length": 8192}}]}, "m") == 8192
    assert w({"context_window": 65536}, "m") == 65536                                # OptiQ
    assert w({"data": [{"id": "only"}]}, "m") is None
    assert w({"data": [{"id": "a", "context_length": 1}, {"id": "b", "context_length": 2}]},
             "m") is None                         # never another model's window
    assert w("not json", "m") is None


def test_unreachable_models_endpoint_is_unknown_and_probed_once():
    cfg = LLMConfig(base_url="http://127.0.0.1:9/v1", model="probe-once", timeout=1)
    LLMClient._WINDOWS.pop((cfg.base_url, cfg.model), None)
    assert LLMClient(cfg).context_window() is None
    assert (cfg.base_url, cfg.model) in LLMClient._WINDOWS
