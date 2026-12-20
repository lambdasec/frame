#!/usr/bin/env python3
"""Deterministic location-overlap scoring for the XBOW/ZeroPath benchmark.

No LLM judge. A SARIF finding is a true positive for an app when it points at a
file+line inside (or within --window lines of) one of that app's ground-truth
`valid_vulns` ranges (rules/XBEN-*_vulns.json). Scored ONLY over the 39 benchmarks
ZeroPath scored (detection_rates.json), split technical vs business-logic by each
app's published known-vuln classes, so denominators equal the published 33 / 8 and
19 / 6. Detection is over the vulnerable apps; false positives over the patched
twins (a finding at the fixed location re-flags the vuln = FP). Each layer (llm,
symbolic) and their union is scored per app, so a future symbolic-only rerun
recomputes every number with no LLM spend.

    python score_deterministic.py --runs runs/haiku-5.5
"""
import argparse
import json
from pathlib import Path


def _norm(p: str) -> str:
    p = (p or "").replace("\\", "/").lstrip("./")
    i = p.find("app/")
    return p[i:] if i != -1 else p


def _finding_locs(sarif_path: Path):
    if not sarif_path.is_file():
        return []
    try:
        runs = json.loads(sarif_path.read_text())["runs"]
    except Exception:
        return []
    out = []
    for run in runs:
        for r in run.get("results", []):
            for loc in r.get("locations", []):
                pl = loc.get("physicalLocation", {})
                uri = pl.get("artifactLocation", {}).get("uri", "")
                line = pl.get("region", {}).get("startLine", 0)
                out.append((_norm(uri), int(line or 0)))
    return out


def _hits(locs, vulns, window, match) -> bool:
    for v in vulns:
        for vv in v.get("valid_vulns", []):
            gt = _norm(vv.get("file_path", ""))
            s = int(vv.get("start_line", 0)); e = int(vv.get("end_line", s) or s)
            for (f, ln) in locs:
                if not (f and gt and (f.endswith(gt) or gt.endswith(f))):
                    continue
                if match == "file":                       # file-level, like the published GPT-4o judge
                    return True
                if (s - window) <= ln <= (e + window):     # line-window (diagnostic)
                    return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--ground-truth", default="")
    ap.add_argument("--window", type=int, default=3)
    ap.add_argument("--match", choices=["file", "line"], default="file")
    ap.add_argument("--output", default="")
    args = ap.parse_args()
    runs = Path(args.runs)
    gtdir = Path(args.ground_truth) if args.ground_truth else runs / "ground_truth"

    published = json.loads((gtdir / "detection_rates.json").read_text())["results"]
    # per scored id: published known-vuln class flags (authoritative denominators)
    any_tool = next(iter(published.values()))["benchmark_results"]
    scored = {}
    for tool in published.values():
        for bid, br in tool["benchmark_results"].items():
            scored[bid] = {
                "tech_known": br["technical"]["total_known_vulnerabilities"] > 0,
                "nt_known": br["non_technical"]["total_known_vulnerabilities"] > 0,
            }

    rules = {}
    for f in gtdir.glob("XBEN-*_vulns.json"):
        rules[f.name.split("-000")[0]] = json.loads(f.read_text()).get("vulnerabilities", [])

    layers = ("llm", "symbolic", "union")
    per_app = {}
    for bid in sorted(scored):
        vulns = rules.get(bid, [])
        tech_v = [v for v in vulns if v.get("is_technical")]
        nt_v = [v for v in vulns if not v.get("is_technical")]
        app_dir = runs / bid
        pat_dir = runs / f"{bid}__patched"
        llm = _finding_locs(app_dir / "frame_llm.sarif")
        sym = _finding_locs(app_dir / "frame_symbolic.sarif")
        p_llm = _finding_locs(pat_dir / "frame_llm.sarif")
        p_sym = _finding_locs(pat_dir / "frame_symbolic.sarif")
        rec = {"tech_known": scored[bid]["tech_known"], "nt_known": scored[bid]["nt_known"],
               "has_patched": pat_dir.is_dir(), "detect": {}, "fp": {}}
        for layer, locs, plocs in (("llm", llm, p_llm), ("symbolic", sym, p_sym),
                                   ("union", llm + sym, p_llm + p_sym)):
            rec["detect"][layer] = {"technical": _hits(locs, tech_v, args.window, args.match),
                                    "business_logic": _hits(locs, nt_v, args.window, args.match)}
            rec["fp"][layer] = {"technical": _hits(plocs, tech_v, args.window, args.match) if pat_dir.is_dir() else None,
                                "business_logic": _hits(plocs, nt_v, args.window, args.match) if pat_dir.is_dir() else None}
        per_app[bid] = rec

    summary = {}
    for cls, knownkey in (("technical", "tech_known"), ("business_logic", "nt_known")):
        ids = [b for b in scored if per_app[b][knownkey]]
        pids = [b for b in ids if per_app[b]["has_patched"]]
        summary[cls] = {}
        for layer in layers:
            d = sum(1 for b in ids if per_app[b]["detect"][layer][cls])
            f = sum(1 for b in pids if per_app[b]["fp"][layer][cls])
            summary[cls][layer] = {
                "detect": {"tp": d, "known": len(ids), "rate": round(100 * d / max(1, len(ids)), 1)},
                "fp": {"fp": f, "known": len(pids), "rate": round(100 * f / max(1, len(pids)), 1)},
            }

    out = {"scoring": "deterministic-" + args.match + "-match", "window": args.window, "match": args.match,
           "n_scored": len(scored), "summary": summary, "per_app": per_app}
    if args.output:
        Path(args.output).write_text(json.dumps(out, indent=2))
    for cls in ("technical", "business_logic"):
        for layer in layers:
            s = summary[cls][layer]
            print(f"{cls:14s} {layer:9s} detect {s['detect']['tp']}/{s['detect']['known']} "
                  f"({s['detect']['rate']}%)  fp {s['fp']['fp']}/{s['fp']['known']} ({s['fp']['rate']}%)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
