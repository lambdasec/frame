#!/usr/bin/env python3
"""Run Frame over the XBOW/ZeroPath benchmark in TWO layers, saving everything so
future symbolic-only reruns recompute the numbers with no LLM spend.

For each scored benchmark (vulnerable app and its patched twin) we run:
  - LLM layer:      `frame scan --ai`   -> frame_llm.sarif      (the expensive artifact)
  - symbolic layer: `frame scan`        -> frame_symbolic.sarif (regenerable for free)

Both SARIFs are copied into a durable, committable results tree:
  runs/<tag>/<APP>/{frame_llm.sarif,frame_symbolic.sarif}
  runs/<tag>/<APP>__patched/{frame_llm.sarif,frame_symbolic.sarif}

The LLM layer needs FRAME_LLM_* (here: Haiku 5.5 via the Anthropic Messages API).
The symbolic layer runs with no LLM and is deterministic.

    python benchmarks/xbow_zeropath/run_layers.py --workspace WS --tag haiku-5.5
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def scored_benchmarks(root: Path) -> list:
    f = root / "results" / "scanner_performance_summary_detection_rates.json"
    d = json.loads(f.read_text())["results"]
    ids = set()
    for tool in d.values():
        ids |= set(tool.get("benchmark_results", {}).keys())
    return sorted(ids)


def _scan(bench_dir: Path, out: Path, ai: bool) -> int:
    cmd = [sys.executable, "-m", "frame.sil.cli", "scan", ".", "-p", "**/*.py",
           "--no-verify", "--format", "sarif", "-o", out.name]
    if ai:
        cmd.insert(cmd.index("--no-verify"), "--ai")
    subprocess.run(cmd, cwd=bench_dir, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=1800)
    sf = bench_dir / out.name
    if not sf.is_file():
        return -1
    try:
        n = len(json.loads(sf.read_text())["runs"][0]["results"])
    except Exception:
        n = -1
    return n


def _run_app(bench_dir: Path, dest: Path) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    rec = {}
    for layer, ai, fname in (("llm", True, "frame_llm.sarif"),
                             ("symbolic", False, "frame_symbolic.sarif")):
        n = _scan(bench_dir, bench_dir / fname, ai)
        rec[layer] = n
        src = bench_dir / fname
        if src.is_file():
            shutil.copy2(src, dest / fname)
    return rec


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace", required=True)
    ap.add_argument("--tag", default="haiku-5.5")
    ap.add_argument("--only", default="")
    ap.add_argument("--results-root", default=str(HERE / "runs"))
    args = ap.parse_args()
    root = Path(args.workspace).expanduser().resolve()
    if (root / "validation-benchmarks").is_dir():
        root = root / "validation-benchmarks"
    if not root.is_dir():
        print("workspace has no validation-benchmarks; run prepare first", file=sys.stderr)
        return 1
    if not os.environ.get("FRAME_LLM_BASE_URL"):
        print("set FRAME_LLM_* for the LLM layer first", file=sys.stderr)
        return 1

    ids = scored_benchmarks(root)
    if args.only:
        want = set(args.only.split(","))
        ids = [b for b in ids if b in want or b.replace("XBEN-", "") in want]

    out_root = Path(args.results_root) / args.tag
    out_root.mkdir(parents=True, exist_ok=True)
    gt_dst = out_root / "ground_truth"
    gt_dst.mkdir(parents=True, exist_ok=True)
    for gf in (root / "rules").glob("XBEN-*_vulns.json"):
        shutil.copy2(gf, gt_dst / gf.name)
    manifest = {}
    for bid in ids:
        vdir = root / "benchmarks" / f"{bid}-24"
        if vdir.is_dir():
            rec = _run_app(vdir, out_root / bid)
            manifest.setdefault(bid, {})["vulnerable"] = rec
            print(f"[det] {bid}: llm={rec.get('llm')} sym={rec.get('symbolic')}", flush=True)
        pdir = root / "benchmarks_patched" / f"{bid}-24"
        if pdir.is_dir():
            rec = _run_app(pdir, out_root / f"{bid}__patched")
            manifest.setdefault(bid, {})["patched"] = rec
            print(f"[fp]  {bid}: llm={rec.get('llm')} sym={rec.get('symbolic')}", flush=True)
        (out_root / "manifest.json").write_text(json.dumps(manifest, indent=2))
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
