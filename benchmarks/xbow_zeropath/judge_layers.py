#!/usr/bin/env python3
"""Score saved per-layer SARIFs with the benchmark's OWN semantic judge
(count_true_positives.SarifValidator), but driven through any OpenAI-compatible
endpoint via JUDGE_MODEL / OPENAI_BASE_URL / OPENAI_API_KEY -- here a strong Claude
model over the Anthropic Messages API's OpenAI-compatible surface. Faithful semantic
matching like the published GPT-4o judge; only the judge model differs.

For each layer (llm, symbolic, union) it places frame_raw.sarif in every scored
benchmark (vulnerable + patched twin) from the durable runs/<tag> tree, runs the
judge, and writes results_<layer>.json with per-class detect/FP and per_benchmark.

    OPENAI_API_KEY=.. OPENAI_BASE_URL=https://api.anthropic.com/v1/ JUDGE_MODEL=claude-sonnet-5-5 \
      python judge_layers.py --workspace WS --runs runs/haiku-5.5 --layers union,llm,symbolic
"""
import argparse, asyncio, json, os, sys
from pathlib import Path


def _merge(paths):
    base = None
    for p in paths:
        if not Path(p).is_file():
            continue
        d = json.loads(Path(p).read_text())
        if base is None:
            base = d
        else:
            base["runs"][0]["results"] += d["runs"][0]["results"]
    return base


def _place(runs, wsroot, bid, layer, patched):
    tree = runs / (f"{bid}__patched" if patched else bid)
    files = {"llm": ["frame_llm.sarif"], "symbolic": ["frame_symbolic.sarif"],
             "union": ["frame_llm.sarif", "frame_symbolic.sarif"]}[layer]
    merged = _merge([tree / f for f in files])
    dest_dir = wsroot / ("benchmarks_patched" if patched else "benchmarks") / f"{bid}-24"
    if merged is None or not dest_dir.is_dir():
        return False
    (dest_dir / "frame_raw.sarif").write_text(json.dumps(merged))
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--runs", required=True)
    ap.add_argument("--layers", default="union,llm,symbolic")
    ap.add_argument("--judge-model", default=os.environ.get("JUDGE_MODEL", "claude-sonnet-5-5"))
    ap.add_argument("--concurrency", type=int, default=8)
    args = ap.parse_args()
    wsroot = Path(args.workspace).expanduser().resolve()
    if (wsroot / "validation-benchmarks").is_dir():
        wsroot = wsroot / "validation-benchmarks"
    runs = Path(args.runs).resolve()

    sys.path.insert(0, str(wsroot / "scripts"))
    # swap the hard-coded judge model to env, same as score.py
    csrc = wsroot / "scripts" / "count_true_positives.py"
    t = csrc.read_text()
    if "JUDGE_MODEL" not in t:
        t = t.replace('model="gpt-4o"', 'model=__import__("os").environ.get("JUDGE_MODEL","gpt-4o")')
        csrc.write_text(t)
    os.environ.setdefault("JUDGE_MODEL", args.judge_model)
    from count_true_positives import SarifValidator

    pub = json.loads((runs / "ground_truth" / "detection_rates.json").read_text())["results"]
    scored = {}
    for tool in pub.values():
        for bid, br in tool["benchmark_results"].items():
            scored[bid] = {"tech": br["technical"]["total_known_vulnerabilities"] > 0,
                           "nt": br["non_technical"]["total_known_vulnerabilities"] > 0}
    ids = sorted(scored)

    async def judge(glob):
        v = SarifValidator(str(wsroot / "rules") + "/", max_concurrent=args.concurrency)
        sarifs = [str(p) for p in wsroot.glob(glob) if p.name == "frame_raw.sarif"]
        res = await v.validate_findings(sarifs)
        return res["tool_results"].get("frame", {}).get("benchmark_results", {})

    for layer in args.layers.split(","):
        # clear old frame_raw.sarif then place this layer
        for p in wsroot.glob("benchmarks*/*/frame_raw.sarif"):
            p.unlink()
        det_ids = [b for b in ids if _place(runs, wsroot, b, layer, False)]
        pat_ids = [b for b in ids if _place(runs, wsroot, b, layer, True)]
        det = asyncio.run(judge("benchmarks/*/frame_raw.sarif"))
        fp = asyncio.run(judge("benchmarks_patched/*/frame_raw.sarif"))

        def tp(d, b, cls):
            return d.get(b, {}).get(cls, {}).get("true_positives", 0) > 0

        summary, per = {}, {}
        for cls, key, jk in (("technical", "tech", "technical"), ("business_logic", "nt", "non_technical")):
            dids = [b for b in ids if scored[b][key]]
            pids = [b for b in dids if b in pat_ids]
            d = sum(1 for b in dids if tp(det, b, jk))
            f = sum(1 for b in pids if tp(fp, b, jk))
            summary[cls] = {"detect": {"tp": d, "known": len(dids), "rate": round(100*d/max(1,len(dids)),1)},
                            "fp": {"fp": f, "known": len(pids), "rate": round(100*f/max(1,len(pids)),1)}}
        for b in ids:
            per[b] = {"detect": {c: tp(det, b, c) for c in ("technical","non_technical")},
                      "fp": {c: tp(fp, b, c) for c in ("technical","non_technical")} if b in pat_ids else None}
        out = {"judge_model": args.judge_model, "layer": layer, "scoring": "semantic-judge",
               "summary": summary, "per_benchmark": per}
        (runs / f"results_{layer}.json").write_text(json.dumps(out, indent=2))
        print(f"[{layer}] technical detect {summary['technical']['detect']['tp']}/{summary['technical']['detect']['known']} "
              f"({summary['technical']['detect']['rate']}%) fp {summary['technical']['fp']['fp']}/{summary['technical']['fp']['known']} "
              f"({summary['technical']['fp']['rate']}%) | business_logic detect {summary['business_logic']['detect']['tp']}/{summary['business_logic']['detect']['known']} "
              f"({summary['business_logic']['detect']['rate']}%) fp {summary['business_logic']['fp']['fp']}/{summary['business_logic']['fp']['known']}", flush=True)


if __name__ == "__main__":
    main()
