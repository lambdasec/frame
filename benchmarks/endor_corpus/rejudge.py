#!/usr/bin/env python3
"""Judge findings with Claude Haiku 5.5 through Anthropic's Messages API: the standard judge
for the Endor corpus numbers (`judged_findings.haiku.json`).

Every finding of every tool is judged with the same prompt and code window as the original
Sonnet judge (`judge_ground_truth.build_prompt`, 12 lines either side; lines over 1,500
characters, i.e. minified bundles, are cut and marked). Three steps, so prompts can be built
where the code is and sent from where the key is:

    # 1. prompts for every finding not yet in the cache (saved scans and/or the Sonnet cache)
    python -m benchmarks.endor_corpus.rejudge prompts --workspace /tmp/endor-corpus \\
        --scan frame-project.json --scan frame-july.json --include-cache -o prompts.jsonl
    # 2. send them (ANTHROPIC_API_KEY; requests go to api.anthropic.com only)
    python -m benchmarks.endor_corpus.rejudge run prompts.jsonl -o verdicts.jsonl
    # 3. merge into the cache
    python -m benchmarks.endor_corpus.rejudge merge prompts.jsonl verdicts.jsonl

`run` is resumable (verdicts already written are skipped; errors are retried) and needs only
the standard library.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
CACHE = HERE / "judged_findings.haiku.json"
MODEL = "claude-haiku-5-5"
API = "https://api.anthropic.com/v1/messages"
MAX_LINE = 1500
VERDICTS = ("true_positive", "false_positive", "uncertain")

Key = Tuple[str, str, int, Optional[str], str]


def finding_key(f: Dict[str, Any]) -> Key:
    from benchmarks.endor_corpus.measure_frame import _rel
    return (f["repo"], _rel(f.get("path"), f["repo"]), int(f.get("line") or 0),
            f.get("cwe"), f.get("tool", "frame"))


def _load(path: Path) -> List[Dict[str, Any]]:
    return json.loads(path.read_text()) if path.exists() else []


def build_prompts(workspace: Path, scans: List[Path], include_cache: bool,
                  cache_path: Path = CACHE) -> List[Dict[str, Any]]:
    from benchmarks.endor_corpus import judge_ground_truth as J
    done = {finding_key(c) for c in _load(cache_path) if c.get("status") in VERDICTS}
    findings: List[Dict[str, Any]] = []
    if include_cache:                                 # everything the Sonnet judge saw
        findings += _load(HERE / "judged_findings.json")
    for s in scans:
        for f in json.loads(s.read_text())["findings"]:
            findings.append({**f, "tool": "frame", "rule_id": f"frame/{f.get('type')}"})
    out, seen = [], set(done)
    for f in findings:
        k = finding_key(f)
        if k in seen:
            continue
        seen.add(k)
        repo, rel, line, _, _ = k
        ctx = J.extract_context(workspace / repo, rel, line)
        ctx = "\n".join(x if len(x) <= MAX_LINE else x[:MAX_LINE] + " ...[line truncated]"
                        for x in ctx.split("\n"))
        out.append({"id": len(out), "repo": repo, "path": rel, "line": line, "cwe": k[3],
                    "tool": k[4], "rule_id": f.get("rule_id"),
                    "prompt": J.build_prompt({**f, "path": rel}, ctx)})
    return out


def _extract(text: str) -> Optional[Dict[str, Any]]:
    s, e = text.find("{"), text.rfind("}")
    try:
        return json.loads(text[s:e + 1]) if s != -1 else None
    except json.JSONDecodeError:
        return None


def judge(prompt: str, key: str, model: str = MODEL) -> Dict[str, Any]:
    """One verdict. Never raises: a failure is a verdict of "error" (retried by `run`)."""
    body = json.dumps({"model": model, "max_tokens": 3000,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    err = "retries exhausted"
    for attempt in range(6):
        req = urllib.request.Request(API, data=body, headers={
            "x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=180) as r:
                d = json.loads(r.read())
        except urllib.error.HTTPError as e:
            err = f"{e.code} {e.read().decode(errors='replace')[:300]}"
            if e.code in (429, 500, 502, 503, 529):
                time.sleep(2 ** attempt)
                continue
            return {"verdict": "error", "error": err}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            err = str(e)
            time.sleep(2 ** attempt)
            continue
        text = "".join(b.get("text", "") for b in d.get("content", []) if b.get("type") == "text")
        obj = _extract(text) or {}
        v = obj.get("verdict")
        return {"verdict": v if v in VERDICTS else "error", "confidence": obj.get("confidence"),
                "reasoning": obj.get("reasoning"), "model": d.get("model"), "usage": d.get("usage")}
    return {"verdict": "error", "error": err}


def run(prompts_path: Path, out_path: Path, workers: int = 8, model: str = MODEL) -> None:
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise SystemExit("ANTHROPIC_API_KEY is not set")
    done = set()
    if out_path.exists():
        done = {r["id"] for r in map(json.loads, out_path.read_text().splitlines())
                if r.get("verdict") != "error"}
    todo = [p for p in map(json.loads, prompts_path.read_text().splitlines()) if p["id"] not in done]
    with out_path.open("a") as out, ThreadPoolExecutor(workers) as ex:
        for p, r in zip(todo, ex.map(lambda p: judge(p["prompt"], key, model), todo)):
            out.write(json.dumps({"id": p["id"], **r}) + "\n")
            out.flush()
    rows = [json.loads(x) for x in out_path.read_text().splitlines()]
    tin = sum((r.get("usage") or {}).get("input_tokens", 0) for r in rows)
    tout = sum((r.get("usage") or {}).get("output_tokens", 0) for r in rows)
    print(f"{len(todo)} sent; {len(rows)} rows; "
          f"{sum(r['verdict'] == 'error' for r in rows)} errors; {tin} input / {tout} output tokens")


def merge(prompts_path: Path, verdicts_path: Path, cache_path: Path = CACHE) -> None:
    prompts = {p["id"]: p for p in map(json.loads, prompts_path.read_text().splitlines())}
    verdicts: Dict[int, Dict[str, Any]] = {}
    for r in map(json.loads, verdicts_path.read_text().splitlines()):
        if r["verdict"] != "error" or r["id"] not in verdicts:
            verdicts[r["id"]] = r
    cache = _load(cache_path)
    have = {finding_key(c) for c in cache}
    added = 0
    for i, p in sorted(prompts.items()):
        v = verdicts.get(i)
        if v is None or v["verdict"] == "error" or finding_key(p) in have:
            continue
        cache.append({"repo": p["repo"], "tool": p["tool"], "path": p["path"], "line": p["line"],
                      "cwe": p["cwe"], "rule_id": p.get("rule_id"), "status": v["verdict"],
                      "judge_confidence": v.get("confidence"),
                      "reasoning": (v.get("reasoning") or "")[:500],
                      "source": f"anthropic_api:{v.get('model') or MODEL}"})
        added += 1
    cache.sort(key=lambda c: (c["repo"], c["tool"], c["path"], int(c.get("line") or 0), str(c["cwe"])))
    cache_path.write_text(json.dumps(cache, indent=1) + "\n")
    print(f"added {added}; cache holds {len(cache)} verdicts")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="rejudge", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("prompts")
    a.add_argument("--workspace", type=Path, required=True)
    a.add_argument("--scan", type=Path, action="append", default=[],
                   help="a scan saved by measure_frame --findings-out (repeatable)")
    a.add_argument("--include-cache", action="store_true",
                   help="also judge every finding in judged_findings.json (Frame and Semgrep)")
    a.add_argument("-o", "--output", type=Path, required=True)
    b = sub.add_parser("run")
    b.add_argument("prompts", type=Path)
    b.add_argument("-o", "--output", type=Path, required=True)
    b.add_argument("--workers", type=int, default=8)
    b.add_argument("--model", default=MODEL)
    c = sub.add_parser("merge")
    c.add_argument("prompts", type=Path)
    c.add_argument("verdicts", type=Path)
    args = p.parse_args(argv)
    if args.cmd == "prompts":
        out = build_prompts(args.workspace, args.scan, args.include_cache)
        args.output.write_text("".join(json.dumps(o) + "\n" for o in out))
        print(f"{len(out)} prompts")
    elif args.cmd == "run":
        run(args.prompts, args.output, args.workers, args.model)
    else:
        merge(args.prompts, args.verdicts)
    return 0


if __name__ == "__main__":
    sys.exit(main())
