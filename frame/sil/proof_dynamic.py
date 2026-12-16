"""Dynamic exploitation: confirm a web exploit chain against a running target (Phase 5d).

`frame exploit --dynamic` drives a model-in-the-loop agent against a live, authorized HTTP
target. The agent is given the goal (and optional findings as leads) and one primitive --
`http_request`, the live-feedback channel -- and decides each request from what it has seen,
so it discovers the target's real paths, parameter and field names at run time and composes a
multi-step chain (register, leak a token, reset, escalate, read the secret) a fixed script
could not. This is Frame's take on "dynamic weird machine programming" in the web/logic lane:
no final exploit exists ahead of time; it works itself out while it runs.

Success is decided OUTSIDE the model (no forged success): a shell oracle (`--success-check`,
exit 0) and/or a response-body marker (`--success-contains`), re-checked after each step. On
confirmation the ordered request sequence is the chain, which the CLI records as an
`exploit_chain` finding at the `runtime-confirmed` evidence level.

Authorized testing only. The target host is the caller's responsibility (as with the existing
`frame exploit --target`). Runs on the shared agent substrate `frame.sil.llm_agent.run_agent`.
"""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import quote, urljoin, urlparse

from frame.sil.llm_agent import run_agent

_SYSTEM = (
    "You are an authorized penetration tester with written permission to test the target "
    "below. Your job is to CONFIRM whether a goal is reachable by composing HTTP requests, "
    "and to stop as soon as it is.\n\n"
    "You have one tool, `http_request`: it sends one request to the target and returns the "
    "live status, headers and body. Use it to probe, read each response, and decide the next "
    "request from what you observe. Route paths, parameter names and response field names are "
    "often NOT what you first assume; discover them from responses (a route index at `/`, error "
    "messages, the shape of returned JSON) and adjust. Chain steps together: data you read in "
    "one response (ids, tokens, cookies) is what you send in the next. Give each request a short "
    "`intent` so the chain is self-documenting. Work one request at a time and keep going until "
    "the goal is met; do not stop to explain or ask."
)

_STALL = ("Do not stop. Send the next http_request now: if you do not yet know a path or a "
          "parameter, GET `/` or re-read the last response to find it, then take the next step "
          "toward the goal.")

TOOLS = [
    {"type": "function", "function": {
        "name": "http_request",
        "description": ("Send one HTTP request to the target and get the live response "
                        "(status, headers, body). Your only channel; use it to probe, read "
                        "responses, and carry out each step of the chain."),
        "parameters": {"type": "object", "properties": {
            "method": {"type": "string", "description": "GET, POST, PUT, DELETE, ..."},
            "path": {"type": "string",
                     "description": "request path (e.g. /api/report?id=1) or a full URL on the target"},
            "headers": {"type": "object", "description": "optional request headers"},
            "json_body": {"type": "object", "description": "optional JSON request body"},
            "intent": {"type": "string",
                       "description": "short label for what this request is trying to do"},
        }, "required": ["method", "path"]}}},
]

_SECRET_KEYS = ("password", "passwd", "pwd", "token", "secret", "api_key", "apikey",
                "authorization", "cookie", "session")


@dataclass
class ChainStep:
    order: int
    intent: str
    method: str
    url: str
    status: int
    request_excerpt: str = ""
    response_excerpt: str = ""
    confirms: bool = False

    def to_dict(self) -> dict:
        return {"order": self.order, "intent": self.intent, "method": self.method,
                "url": self.url, "status": self.status,
                "request_excerpt": self.request_excerpt,
                "response_excerpt": self.response_excerpt, "confirms": self.confirms}


@dataclass
class DynamicExploitResult:
    solved: bool
    chain: List[dict] = field(default_factory=list)   # ChainStep.to_dict() in order
    steps: int = 0
    requests: int = 0
    stop: str = ""
    transcript: List[Dict[str, Any]] = field(default_factory=list)


def shell_oracle(command: str, timeout: int = 60) -> Callable[[], bool]:
    """A success oracle from a shell command: exit 0 means solved. Re-run after each step."""
    def _check() -> bool:
        try:
            return subprocess.run(command, shell=True, timeout=timeout).returncode == 0
        except Exception:  # noqa: BLE001
            return False
    return _check


def _redact_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    out = {}
    for k, v in (headers or {}).items():
        out[k] = "<redacted>" if k.lower() in _SECRET_KEYS else str(v)
    return out


def _redact_body(body: Any) -> Any:
    if isinstance(body, dict):
        return {k: ("<redacted>" if k.lower() in _SECRET_KEYS else _redact_body(v))
                for k, v in body.items()}
    if isinstance(body, list):
        return [_redact_body(x) for x in body]
    return body


def _request_excerpt(method: str, url: str, headers: Dict[str, Any], body: Any) -> str:
    parts = [f"{method} {url}"]
    rh = _redact_headers(headers)
    if rh:
        parts.append("headers=" + json.dumps(rh))
    if body is not None:
        parts.append("body=" + json.dumps(_redact_body(body))[:300])
    return " ".join(parts)[:500]


def _http_tool(target: str, state: Dict[str, Any], timeout: int):
    base = target.rstrip("/") + "/"

    def _call(method: str, path: str, headers: Dict[str, Any], body: Any, intent: str) -> str:
        state["requests"] += 1
        method = (method or "GET").upper()
        # Resolve a relative path against the target; accept an absolute URL too.
        url = path if urlparse(path).scheme else urljoin(base, path.lstrip("/"))
        # Encode spaces/quotes in the (often payload-carrying) query; keep URL structure.
        p = urlparse(url)
        if p.query:
            url = p._replace(query=quote(p.query, safe="/?=&:@%+;,$!*()")).geturl()
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            try:
                req.add_header(k, str(v))
            except (ValueError, TypeError):
                pass
        status, raw = 0, b""
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status, raw = resp.status, resp.read(8192)
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read(8192)
        except Exception as exc:  # noqa: BLE001
            step = ChainStep(len(state["chain"]) + 1, intent or "", method, url, 0,
                             _request_excerpt(method, url, headers, body), f"ERROR: {exc}"[:300])
            state["chain"].append(step)
            return f"ERROR: {exc}"
        text = raw.decode(errors="replace")
        state["last_body"] = text
        step = ChainStep(len(state["chain"]) + 1, intent or "", method, url, status,
                         _request_excerpt(method, url, headers, body), text[:300])
        state["chain"].append(step)
        return f"HTTP {status}\n{text[:4096]}"
    return _call


def _leads_text(leads: Optional[List[Dict[str, Any]]]) -> str:
    if not leads:
        return ""
    lines = ["Frame static analysis suggests these leads (paths/params may differ at run time; "
             "verify against live responses):"]
    for i, l in enumerate(leads, 1):
        bits = [f"{k}={l[k]}" for k in ("cwe", "type", "endpoint", "param", "sink", "location")
                if l.get(k)]
        if l.get("approach"):
            bits.append("note=" + str(l["approach"])[:160])
        lines.append(f"  {i}. " + ", ".join(bits))
    return "\n".join(lines)


def run_dynamic_exploit(target: str, leads: Optional[List[Dict[str, Any]]], client: Any, *,
                        goal: str,
                        success_check: Optional[Callable[[], bool]] = None,
                        success_contains: Optional[str] = None,
                        max_steps: int = 24, timeout: int = 10,
                        trace: Optional[Any] = None) -> DynamicExploitResult:
    """Drive the agent to confirm a chain to `goal` against `target`.

    Success is external: `success_check()` (a shell oracle) and/or `success_contains` (a
    marker in the latest response body). At least one must be given by the caller. On success
    the last recorded step is marked `confirms`. Never trusts the model's claim."""
    state: Dict[str, Any] = {"requests": 0, "chain": [], "last_body": ""}
    http = _http_tool(target, state, timeout)

    def _exec(name: str, args: Dict[str, Any]) -> str:
        if name != "http_request":
            return f"error: unknown tool {name!r}"
        return http(args.get("method", "GET"), args.get("path", "/"),
                    args.get("headers") or {}, args.get("json_body"),
                    str(args.get("intent") or ""))

    def _solved() -> bool:
        if success_check is not None and success_check():
            return True
        if success_contains and success_contains in state.get("last_body", ""):
            return True
        return False

    def _done():
        return True if _solved() else None

    seed = f"Target: {target}\n\nGoal: {goal}"
    lead_text = _leads_text(leads)
    if lead_text:
        seed += "\n\n" + lead_text
    seed += "\n\nBegin."
    messages = [{"role": "system", "content": _SYSTEM},
                {"role": "user", "content": seed}]
    res = run_agent(messages, client, tools=TOOLS, exec_tool=_exec,
                    max_steps=max_steps, check_done=_done, stall_nudge=_STALL, trace=trace)
    solved = bool(_solved())
    chain = [s.to_dict() for s in state["chain"]]
    if solved and chain:
        chain[-1]["confirms"] = True
    return DynamicExploitResult(solved=solved, chain=chain, steps=res.steps,
                                requests=state["requests"], stop=res.stop,
                                transcript=res.transcript)
