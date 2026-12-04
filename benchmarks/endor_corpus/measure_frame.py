#!/usr/bin/env python3
"""Measure Frame against the pooled real-world ground truth -- free, no re-judging.

Scans Frame over the 5 real-world corpus repos and scores it against:
  * ground_truth.pooled.json  -> RECALL  (of the known vulns, how many Frame finds)
  * judged_findings.json       -> PRECISION on findings whose verdict is cached;
    findings with no cached verdict are counted as "unjudged" and printed next to
    the precision they are left out of.

Scope is the same for every tool and for the ground truth (`run_endor_corpus.in_scope`):
application code only: tests, vendored and generated files are never scanned or scored.
`--exclude-paths` also scores each repository's `exclude_paths` (corpus.yaml: code the
app ships but never runs, such as juice-shop's codefixes/ quiz snippets) out of scope,
for the ground truth and every tool alike.

Scanning and scoring are separate: `--findings-out FILE` saves the scan with its
provenance (Frame commit, LLM settings), and `--findings FILE` rescores a saved scan
with no scanning at all.

Usage:
    python -m benchmarks.endor_corpus.measure_frame --workspace /tmp/endor-corpus \\
        --findings-out frame-symbolic.json
    python -m benchmarks.endor_corpus.measure_frame --findings frame-symbolic.json
"""

from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from benchmarks.endor_corpus import owasp_benchmark as OB
from benchmarks.endor_corpus import run_endor_corpus as R

HERE = Path(__file__).resolve().parent
REPOS = ["webgoat", "juice-shop", "shopizer", "anonymous-github", "demo-netflicks"]


# Canonicalize closely-equivalent CWE families so a finding isn't counted as a
# miss purely because two tools label the SAME vuln class differently (applied
# symmetrically to Frame, Semgrep, and the ground truth). Kept conservative:
# only well-established equivalences.
_CWE_FAMILY = {
    "CWE-73": "CWE-22",    # external control of file name/path ~ path traversal
    "CWE-77": "CWE-78",    # command injection family
    "CWE-80": "CWE-79",    # basic XSS ~ XSS
    "CWE-259": "CWE-798",  # hardcoded password ~ hardcoded credentials
    "CWE-326": "CWE-327",  # inadequate encryption strength ~ broken crypto
    # MITRE parent/child pairs a tool or the judge labels either way
    "CWE-328": "CWE-327",  # weak hash, a child of broken or risky crypto
    "CWE-338": "CWE-330",  # weak PRNG, a child of insufficiently random values
    "CWE-614": "CWE-319",  # cookie without Secure, a child of cleartext transmission
    "CWE-1004": "CWE-732", # cookie without HttpOnly, a child of incorrect permission assignment
    # improper access control (CWE-284) and its children: the same flaw is labelled IDOR,
    # missing or incorrect authorization depending on the tool or judge
    "CWE-285": "CWE-284", "CWE-639": "CWE-284", "CWE-862": "CWE-284", "CWE-863": "CWE-284",
    # injection into a query language (CWE-943) and its children: SQL, LDAP, XPath, XQuery; and
    # code injection (CWE-94, eval CWE-95), since a query engine that runs JavaScript (MongoDB's
    # `$where`) makes the same flaw either one, and tools and the judge label it both ways
    # (proposed in discussion #10)
    "CWE-89": "CWE-943", "CWE-90": "CWE-943", "CWE-643": "CWE-943", "CWE-652": "CWE-943",
    "CWE-94": "CWE-943", "CWE-95": "CWE-943",
}


def _norm_cwe(c: Any, exact: bool = False) -> Optional[str]:
    """A CWE as `CWE-n`, folded into its family (`_CWE_FAMILY`) unless `exact`."""
    n = OB.cwe_to_int(c)
    if n is None:
        return None
    cwe = f"CWE-{n}"
    return cwe if exact else _CWE_FAMILY.get(cwe, cwe)


def _rel(path: str, repo: str) -> str:
    # Only strip the repo prefix from absolute paths, first occurrence (the repo
    # name can recur in the path, e.g. WebGoat's org/owasp/webgoat/ package).
    p = (path or "").replace("\\", "/")
    if p.startswith("/"):
        marker = f"/{repo}/"
        i = p.find(marker)
        return p[i + len(marker):] if i != -1 else p.lstrip("/")
    return p.lstrip("./")


def load_corpus() -> Dict[str, Dict[str, Any]]:
    return {c["name"]: c for c in yaml.safe_load((HERE / "corpus.yaml").read_text())["repos"]}


def _excludes(corpus: Dict[str, Dict[str, Any]], repo: str) -> List[str]:
    return list((corpus.get(repo) or {}).get("exclude_paths") or [])


def provenance(llm_triage: bool, llm_detect: bool) -> Dict[str, Any]:
    """What a reader needs to replay a scan: the Frame commit and the LLM settings."""
    import frame
    from frame import config
    root = Path(frame.__file__).resolve().parent.parent

    def git(*a: str) -> str:
        r = subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)
        return r.stdout.strip()

    prov: Dict[str, Any] = {
        "frame_commit": git("rev-parse", "HEAD") or None,
        "frame_tree_dirty": bool(git("status", "--porcelain", "--", "frame")),
        "python": platform.python_version(),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "llm_detect": llm_detect, "llm_triage": llm_triage,
    }
    if llm_detect or llm_triage:
        prov["llm_model"] = config.setting("llm", "model")
        prov["llm_drop_threshold"] = config.setting("llm", "drop_threshold")
        prov["llm_max_tool_steps"] = config.setting("llm", "max_tool_steps")
    prov["aggressive_detectors"] = bool(config.setting("engine", "aggressive_detectors"))
    return prov


def scan_repo(repo: str, repo_dir: Path, patterns: List[str],
              llm_triage: bool = False, llm_detect: bool = False,
              per_file: bool = False, hunt: Optional[List[str]] = None,
              hunt_status: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Scan the repository's in-scope files as one project (cross-file analysis, as `frame
    scan DIR` runs), or with `per_file` each file on its own (how the July 2026 numbers
    were measured)."""
    from frame.sil import FrameScanner
    exts = R.patterns_to_extensions(patterns)
    sc = FrameScanner(language="python", verify=False,
                      llm_triage=llm_triage, llm_detect=llm_detect,
                      hunt_authz=bool(hunt), hunt_options={"classes": list(hunt)} if hunt else None)
    files = [fp for fp in R.collect_files(repo_dir) if fp.suffix.lower() in exts]
    root = repo_dir.resolve()
    if per_file:
        results = []
        for fp in files:
            try:
                results.append(sc.scan_file(str(fp)))
            except Exception:
                continue
    else:
        results = sc.scan_directory(str(repo_dir), pattern=None, extensions=sorted(exts),
                                    exclude_dirs=sorted(R.EXCLUDE_DIRS), only_files=files,
                                    project_root=str(repo_dir))
        if hunt and hunt_status is not None:
            hunt_status[repo] = {k: v for k, v in (sc.last_hunt_status or {}).items()
                                 if k in ("stop", "units", "deferred", "unresolved", "error")}
    wanted = {fp.resolve() for fp in files}
    out = []
    for res in results:
        fp = Path(res.filename).resolve()
        if fp not in wanted:                  # a file the project analysis read for context
            continue
        rel = str(fp.relative_to(root))
        for v in res.vulnerabilities:
            out.append({"repo": repo, "path": rel, "line": v.line, "cwe": v.cwe_id,
                        "type": getattr(v.type, "value", str(v.type)),
                        "source_var": getattr(v, "source_var", None)})
    return out


def _count_llm_tokens() -> List[Any]:
    """Record every LLM client the scan creates, so the run's tokens can be summed."""
    from frame.sil import llm_client
    clients: List[Any] = []
    init = llm_client.LLMClient.__init__

    def recording_init(self, *a, **kw):
        init(self, *a, **kw)
        clients.append(self)
    llm_client.LLMClient.__init__ = recording_init
    return clients


def scan(workspace: Path, llm_triage: bool = False, llm_detect: bool = False,
         repos: Optional[List[str]] = None, per_file: bool = False,
         hunt: Optional[List[str]] = None) -> Dict[str, Any]:
    corpus = load_corpus()
    clients = _count_llm_tokens() if (llm_triage or llm_detect or hunt) else []
    hunt_status: Dict[str, Any] = {}
    if llm_triage:
        # the documented pairing: Java's context-dependent detectors (CSRF disabled,
        # field-initializer secrets) only with triage, which drops their false positives
        from frame import config
        config.override("engine", "aggressive_detectors", True)
    findings: List[Dict[str, Any]] = []
    missing = []
    for repo in REPOS:
        rd = workspace / repo
        if (repos and repo not in repos) or not rd.exists():
            missing.append(repo)
            continue
        findings += scan_repo(repo, rd, corpus[repo]["supported_patterns"],
                              llm_triage, llm_detect, per_file, hunt, hunt_status)
    prov = provenance(llm_triage, llm_detect or bool(hunt))
    if hunt:
        prov["hunt_classes"] = list(hunt)
        prov["hunt_status"] = hunt_status
    prov["scan_mode"] = "per-file" if per_file else "project"
    if clients:
        prov["llm_tokens"] = {k: sum(c.stats.get(k, 0) for c in clients)
                              for k in ("prompt_tokens", "cached_tokens", "completion_tokens")}
    return {"provenance": prov, "repos_missing": missing, "findings": findings}


def score(scan_result: Dict[str, Any], gt_path: Path, cache_path: Path,
          window: int = 5, exclude_paths: bool = False, exact_cwe: bool = False) -> Dict[str, Any]:
    """Recall matches a pool entry on file and CWE family (`exact_cwe`: the CWE as written, for
    every tool alike); precision reads the judge's verdict on each finding. Pool entries a code
    review removed (`status: removed_on_review`, with the evidence in `review`) are not scored."""
    corpus = load_corpus()
    if not exclude_paths:
        corpus = {k: {**v, "exclude_paths": []} for k, v in corpus.items()}
    pool = json.loads(gt_path.read_text())
    gt_all = [e for e in pool if e.get("status", "true_positive") == "true_positive"]
    removed = Counter(e["repo"] for e in pool if e.get("status", "true_positive") != "true_positive")
    cache = json.loads(cache_path.read_text()) if cache_path.exists() else []
    scanned = [r for r in REPOS if r not in scan_result.get("repos_missing", [])]

    def scoped(repo: str, path: str) -> bool:
        return R.in_scope(_rel(path, repo), _excludes(corpus, repo))

    gt = [e for e in gt_all if scoped(e["repo"], e.get("path"))]
    out_of_scope = Counter(e["repo"] for e in gt_all if not scoped(e["repo"], e.get("path")))

    # verdict cache: (repo, rel, cwe) -> list of (line, status)
    verdicts: Dict[Tuple[str, str, str], List[Tuple[int, str]]] = defaultdict(list)
    for c in cache:
        if c.get("tool") != "frame":
            continue
        key = (c["repo"], _rel(c.get("path"), c["repo"]), _norm_cwe(c.get("cwe")))
        verdicts[key].append((int(c.get("line") or 0), c.get("status")))

    gt_by_repo: Dict[str, List[Tuple[str, str, int]]] = defaultdict(list)
    for e in gt:
        gt_by_repo[e["repo"]].append(
            (_rel(e.get("path"), e["repo"]), _norm_cwe(e.get("cwe"), exact_cwe), int(e.get("line") or 0)))

    # Semgrep reference (Semgrep is not re-run: its detections and verdicts are the
    # committed ones). Recall is matched the SAME file+CWE way as Frame, against all of
    # Semgrep's detections; precision is its own judged findings. Both in scope.
    sem_file_cwe: Dict[str, set] = defaultdict(set)
    for repo in REPOS:
        sf = HERE / f"ground_truth.{repo}.semgrep.json"
        if sf.exists():
            for rr in json.loads(sf.read_text()):
                if isinstance(rr, dict) and "_comment" not in rr and scoped(repo, rr.get("path")):
                    sem_file_cwe[repo].add((_rel(rr.get("path"), repo), _norm_cwe(rr.get("cwe"), exact_cwe)))
    sem_recall_repo: Counter = Counter()
    for e in gt:
        if (_rel(e.get("path"), e["repo"]), _norm_cwe(e.get("cwe"), exact_cwe)) in sem_file_cwe.get(e["repo"], set()):
            sem_recall_repo[e["repo"]] += 1
    sem_prec: Counter = Counter()
    for c in cache:
        if c.get("tool") == "semgrep" and c["repo"] in scanned and scoped(c["repo"], c.get("path")):
            sem_prec[c.get("status") or "unjudged"] += 1

    findings_by_repo: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in scan_result["findings"]:
        if scoped(f["repo"], f["path"]):
            findings_by_repo[f["repo"]].append(f)

    matched_gt = 0
    prec: Counter = Counter()
    per_repo = {}
    for repo in REPOS:
        if repo not in scanned:
            per_repo[repo] = {"error": "not scanned"}
            continue
        findings_norm = [(f["path"], f["line"], _norm_cwe(f["cwe"])) for f in findings_by_repo[repo]]
        # Recall at FILE + CWE (not exact line): two tools routinely report the
        # same vuln at different lines (the query is built on one line, executed
        # several lines later).
        gt_entries = gt_by_repo.get(repo, [])
        frame_file_cwe = {(f["path"], _norm_cwe(f["cwe"], exact_cwe)) for f in findings_by_repo[repo]}
        hit = sum(1 for grel, gcwe, _ in gt_entries if (grel, gcwe) in frame_file_cwe)
        matched_gt += hit

        rp: Counter = Counter()
        for frel, fline, fcwe in findings_norm:
            status = None
            for cline, cstatus in verdicts.get((repo, frel, fcwe), []):
                if abs((fline or 0) - cline) <= window:
                    status = cstatus
                    if cstatus == "true_positive":
                        break
            if status == "true_positive":
                rp["tp"] += 1
            elif status == "false_positive":
                rp["fp"] += 1
            elif status in ("uncertain", "error"):
                rp["uncertain"] += 1
            else:
                rp["unjudged"] += 1
        prec.update(rp)
        per_repo[repo] = {"findings": len(findings_norm), "gt_vulns": len(gt_entries),
                          "frame_recall": hit, "semgrep_recall": sem_recall_repo.get(repo, 0),
                          **dict(rp)}

    total_gt = sum(len(gt_by_repo.get(r, [])) for r in scanned)
    dec = prec["tp"] + prec["fp"]
    sem_dec = sem_prec["true_positive"] + sem_prec["false_positive"]
    sem_matched = sum(sem_recall_repo[r] for r in scanned)
    return {
        "provenance": scan_result.get("provenance"),
        "ground_truth": {"entries": len(gt_all), "removed_on_review": dict(removed), "in_scope": len(gt),
                         "out_of_scope": dict(out_of_scope)},
        "frame": {
            "recall_matched": matched_gt, "total_gt": total_gt,
            "recall": round(matched_gt / total_gt, 3) if total_gt else None,
            "tp": prec["tp"], "fp": prec["fp"],
            "precision": round(prec["tp"] / dec, 3) if dec else None,
            "uncertain": prec["uncertain"], "unjudged": prec["unjudged"]},
        "semgrep": {
            "recall_matched": sem_matched, "total_gt": total_gt,
            "recall": round(sem_matched / total_gt, 3) if total_gt else None,
            "tp": sem_prec["true_positive"], "fp": sem_prec["false_positive"],
            "precision": round(sem_prec["true_positive"] / sem_dec, 3) if sem_dec else None,
            "uncertain": sem_prec["uncertain"] + sem_prec["error"],
            "unjudged": sem_prec["unjudged"]},
        "per_repo": per_repo,
    }


def _row(name: str, s: Dict[str, Any]) -> str:
    recall = f"{s['recall_matched']}/{s['total_gt']} = {s['recall']}"
    prec = f"{s['tp']}TP/{s['fp']}FP = {s['precision']}"
    left_out = f"{s['unjudged']} unjudged, {s['uncertain']} uncertain"
    return f"{name:<10}{recall:<22}{prec:<24}{left_out}"


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="measure_frame",
                                description="Measure Frame vs pooled ground truth (free).")
    p.add_argument("--workspace", type=Path, help="directory holding the cloned corpus repos")
    p.add_argument("--findings", type=Path,
                   help="score a scan saved with --findings-out instead of scanning")
    p.add_argument("--findings-out", type=Path, help="save the scan and its provenance here")
    p.add_argument("--json", type=Path, help="write the scores as JSON here")
    p.add_argument("--ground-truth", type=Path, default=HERE / "ground_truth.pooled.json")
    p.add_argument("--cache", type=Path, default=HERE / "judged_findings.haiku.json",
                   help="verdict cache (default: the Haiku 5.5 judge; judged_findings.json is the "
                        "July Sonnet 5 judge)")
    p.add_argument("--llm-triage", action="store_true",
                   help="Enable the LLM triage pass (needs FRAME_LLM_BASE_URL + "
                        "FRAME_LLM_MODEL env, e.g. a local MLX/optillm endpoint). "
                        "Measures precision lift vs the pooled GT.")
    p.add_argument("--llm-detect", action="store_true",
                   help="Enable the LLM detection pass (adds findings the symbolic "
                        "layer missed; needs the same endpoint env). Measures recall lift.")
    p.add_argument("--hunt", metavar="CLASSES",
                   help="also run the agentic hunt for these flaw classes, comma-separated "
                        "(authz, limits, race, ...; `frame scan --hunt`); needs the LLM endpoint")
    p.add_argument("--per-file", action="store_true",
                   help="scan each file on its own, without cross-file analysis (how the "
                        "July 2026 numbers were measured)")
    p.add_argument("--repos", nargs="+", choices=REPOS,
                   help="scan only these repositories (the rest count as not scanned)")
    p.add_argument("--exclude-paths", action="store_true",
                   help="also score corpus.yaml's exclude_paths (code the app never runs, "
                        "e.g. juice-shop's codefixes/) out of scope, for every tool alike")
    p.add_argument("--exact-cwe", action="store_true",
                   help="match pool entries on the CWE as written, with no family folding, "
                        "for every tool alike")
    args = p.parse_args(argv)
    if bool(args.findings) == bool(args.workspace):
        p.error("give exactly one of --workspace (scan) or --findings (rescore a saved scan)")

    if args.findings:
        scan_result = json.loads(args.findings.read_text())
    else:
        scan_result = scan(args.workspace, llm_triage=args.llm_triage, llm_detect=args.llm_detect,
                           repos=args.repos, per_file=args.per_file,
                           hunt=args.hunt.split(",") if args.hunt else None)
        if args.findings_out:
            args.findings_out.write_text(json.dumps(scan_result, indent=1) + "\n")

    r = score(scan_result, args.ground_truth, args.cache,
              exclude_paths=args.exclude_paths, exact_cwe=args.exact_cwe)
    if args.json:
        args.json.write_text(json.dumps(r, indent=2) + "\n")
    g, prov = r["ground_truth"], r["provenance"] or {}
    print("=== Frame vs Semgrep on the pooled real-world ground truth ===")
    print(f"ground truth: {g['in_scope']} of {g['entries']} entries in scope "
          f"(out of scope: {g['out_of_scope'] or 'none'}; removed on review: "
          f"{g['removed_on_review'] or 'none'}){'; exact CWE' if args.exact_cwe else ''}")
    print(f"frame commit: {prov.get('frame_commit')}"
          f"{' (frame/ has local changes)' if prov.get('frame_tree_dirty') else ''}; "
          f"scan={prov.get('scan_mode', 'per-file')} llm_detect={prov.get('llm_detect')} llm_triage={prov.get('llm_triage')}"
          + (f" model={prov.get('llm_model')} drop_threshold={prov.get('llm_drop_threshold')}"
             if prov.get("llm_detect") or prov.get("llm_triage") else ""))
    if prov.get("llm_tokens"):
        print(f"llm tokens: {prov['llm_tokens']}")
    print(f"\n{'':<10}{'RECALL':<22}{'PRECISION (judged)':<24}LEFT OUT OF PRECISION")
    print(_row("Frame", r["frame"]))
    print(_row("Semgrep", r["semgrep"]))
    print("\nSemgrep is not re-run: its detections and verdicts are the committed ones.")
    print("\nper-repo (frame / semgrep recall of gt_vulns):")
    for repo, s in r["per_repo"].items():
        if "error" in s:
            print(f"  {repo:<18} {s['error']}")
            continue
        print(f"  {repo:<18} frame={s['frame_recall']}/{s['gt_vulns']}  "
              f"semgrep={s['semgrep_recall']}/{s['gt_vulns']}  "
              f"(frame findings={s['findings']}, unjudged={s.get('unjudged', 0)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
