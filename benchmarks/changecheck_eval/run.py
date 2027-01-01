"""Evaluation runner for the check-change / learn-invariants work (W4).

For each pre-registered case in manifest.toml it runs the change check two ways and
reports the delta:

  invariant-only : today's behaviour -- diff only `invariant:`-sourced findings.
  full-diff      : the W1 proposal -- diff the full engine finding set (so the
                   structural/solver findings the engine already produces are not
                   thrown away before the before/after diff).

A reintroduction case is scored CAUGHT when the after (buggy) state has a NEW finding
(absent before) whose CWE matches the case's pre-registered `cwe`. A benign case is
scored by how many new findings it raises (false alarms).

Nothing here is wired into a scan or committed; it drives the public API only. Repos
are plain clones under --repos-dir (kept out of the tree). Local models only.

Usage:
  python run.py --repos-dir /path/to/clones [--mode both] [--case ID]
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    import tomli as tomllib  # type: ignore

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent


def _install_project_packs(tree, repo, man):
    """Seed a repo's project packs into <tree>/.frame/packs, exactly as a real project
    ships them. The scan then picks them up through FrameScanner.use_project_packs (the
    standard .frame/packs auto-discovery), so no engine or scanner behaviour changes --
    only the project-pack application path a real repo already takes. A no-op when the
    manifest maps no pack to this repo (the unseen corpus projects ship none)."""
    if not repo:
        return
    paths = (man.get("project_packs", {}) or {}).get(repo, [])
    if not paths:
        return
    import shutil
    dest = Path(tree) / ".frame" / "packs"
    dest.mkdir(parents=True, exist_ok=True)
    for rel in paths:
        src = REPO_ROOT / rel
        if src.is_file():
            shutil.copy2(src, dest / src.name)


def _scan_all(tree: str):
    """Scan a tree for ALL findings, fingerprinted against its own resolved root.

    `library_mode=True` matches the shipping check-change engine behaviour and the
    RESULTS.md ceiling methodology: the corpus is library code (c-ares, mbedtls, ...)
    whose attacker input enters through a public-API function parameter, so a param is
    a source. A whole-tree `scan_directory` (not a per-file scan) runs the A0
    `_project_c_types` cross-file type pre-pass and the A3.3 cross-file taint group."""
    from frame.sil.scanner import FrameScanner, language_extensions
    from frame.sil.fingerprints import assign_fingerprints
    sc = FrameScanner(language="c", verify=True, use_builtin_packs=True, library_mode=True)
    root = Path(os.path.realpath(tree))
    res = sc.scan_directory(str(root), pattern=None,
                            extensions=language_extensions("c"), project_root=root)
    assign_fingerprints(res, root)
    out = []
    for r in res:
        out.extend(list(r.vulnerabilities))
    return out


def _new_findings(before, after, *, invariant_only: bool):
    """Findings present in `after` but not in `before` (by baseline fingerprint)."""
    from frame.sil.fingerprints import baseline_entry, match_findings

    def keep(v):
        return (not invariant_only) or (v.sink_type or "").startswith("invariant:")

    before = [v for v in before if keep(v)]
    after = [v for v in after if keep(v)]
    prior = defaultdict(list)
    for v in before:
        prior[v.path].append(baseline_entry(v))
    new = []
    for path in {v.path for v in after}:
        curr = [v for v in after if v.path == path]
        m = match_findings(prior.get(path, []), curr)
        new.extend(m.unmatched_current)
    return new


def _changed_files(case, repos_dir):
    """Repo-relative .c/.h files the commit touched -- the only files whose findings
    can differ before/after. ceiling and catch are scoped to these so a stray CWE match
    elsewhere in a large tree is never read as detecting THIS bug. Empty => no scoping
    (synthetic dir cases)."""
    from frame.sil import change_check
    sha = case.get("fix_commit")
    if not sha or case["kind"] == "reintroduction_dirs":
        return set()
    repo = str(Path(repos_dir) / case["repo"])
    try:
        out = change_check._git(repo, "diff-tree", "--no-commit-id", "--name-only",
                                "-r", sha)
    except Exception:
        return set()
    return {ln.strip() for ln in out.splitlines()
            if ln.strip().endswith((".c", ".h", ".cc", ".cpp", ".hpp"))}


def _in_changed(v, changed):
    """A finding located in one of the changed files (by path suffix)."""
    if not changed:
        return True
    p = (v.path or "").replace("\\", "/")
    return any(p == c or p.endswith("/" + c) or c.endswith("/" + p) or p == c.split("/")[-1]
               or p.endswith("/" + c.split("/")[-1]) for c in changed)


def _materialize_pair(case, repos_dir, man):
    """Return (before_tree, after_tree, cleanup) for a case.

    reintroduction      : before = fix_commit tree, after = parent tree (the bug is back).
    reintroduction_dirs : explicit before_dir / after_dir (synthetic).
    benign              : before = parent, after = commit.
    """
    from frame.sil import change_check
    kind = case["kind"]
    if kind == "reintroduction_dirs":
        base = str(HERE.parent.parent / case["before_dir"]) if False else None
        # before_dir/after_dir are relative to the scratch repos_dir's parent by convention
        scratch = Path(repos_dir).parent
        return (str(scratch / case["before_dir"]), str(scratch / case["after_dir"]),
                lambda: None)
    repo = str(Path(repos_dir) / case["repo"])
    tmp = tempfile.mkdtemp(prefix="cceval-")
    if kind == "reintroduction":
        before = change_check.materialize(repo, case["fix_commit"], os.path.join(tmp, "before"))
        after = change_check.materialize(repo, case["parent"], os.path.join(tmp, "after"))
    elif kind == "benign":
        before = change_check.materialize(repo, case["parent"], os.path.join(tmp, "before"))
        after = change_check.materialize(repo, case["commit"], os.path.join(tmp, "after"))
    else:
        raise ValueError(f"unknown kind {kind}")
    _install_project_packs(before, case.get("repo"), man)
    _install_project_packs(after, case.get("repo"), man)
    import shutil
    return before, after, lambda: shutil.rmtree(tmp, ignore_errors=True)


def ceiling_only(case, repos_dir, man):
    """Detection ceiling: does a WHOLE-TREE scan of the buggy state flag the bug's CWE in a
    CHANGED file? Scans the whole tree (not the changed files in isolation) because C/C++ now
    has cross-file analysis -- the A0 `_project_c_types` type pre-pass and the A3.3 cross-file
    taint group both need the other files present, so a per-file scan undercounts. This is the
    same ceiling `run_case` computes, without the before/after diff: only a `detectable` case
    can be caught, so it triages which cases merit a full check-change run."""
    import shutil
    from frame.sil import change_check
    row = {"id": case["id"], "scope": case.get("scope", "?"), "cwe": case.get("cwe", ""),
           "kind": case["kind"]}
    changed = _changed_files(case, repos_dir)
    if case["kind"] == "reintroduction_dirs":
        tree = str(Path(repos_dir).parent / case["after_dir"]); cleanup = lambda: None
    else:
        repo = str(Path(repos_dir) / case["repo"])
        tmp = tempfile.mkdtemp(prefix="cceil-")
        tree = change_check.materialize(repo, case["parent"], os.path.join(tmp, "buggy"))
        _install_project_packs(tree, case.get("repo"), man)
        cleanup = lambda: shutil.rmtree(tmp, ignore_errors=True)
    try:
        after = _scan_all(tree)
    finally:
        cleanup()
    hit = any(v.cwe_id == case.get("cwe") and _in_changed(v, changed) for v in after)
    row["ceiling"] = "detectable" if hit else "undetected"
    return row


def run_case(case, repos_dir, mode, man):
    before_t, after_t, cleanup = _materialize_pair(case, repos_dir, man)
    try:
        before = _scan_all(before_t)
        after = _scan_all(after_t)
    finally:
        cleanup()
    changed = _changed_files(case, repos_dir)
    row = {"id": case["id"], "scope": case.get("scope", "?"),
           "cwe": case.get("cwe", ""), "kind": case["kind"]}
    # Detection ceiling: does the AFTER (buggy) scan flag the bug's CWE IN A CHANGED FILE,
    # before any diff? Scoped to the changed files so a stray CWE match elsewhere in a
    # large tree is never read as detecting this bug. If undetected, no diff mode can
    # catch it -- the miss is the engine's detection reach, not the change check's filter.
    if case["kind"].startswith("reintroduction"):
        row["ceiling"] = ("detectable" if any(
            v.cwe_id == case.get("cwe") and _in_changed(v, changed) for v in after)
            else "undetected")
    for m, inv_only in (("invariant-only", True), ("full-diff", False)):
        if mode not in ("both", m):
            continue
        new = [v for v in _new_findings(before, after, invariant_only=inv_only)
               if _in_changed(v, changed)]
        cwes = [v.cwe_id for v in new]
        if case["kind"].startswith("reintroduction"):
            caught = case.get("cwe", "__none__") in cwes
            row[m] = ("CAUGHT" if caught else "miss") + f" (new={len(new)})"
        else:
            row[m] = f"false_alarms={len(new)}"
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repos-dir", required=True, help="dir holding the corpus clones")
    ap.add_argument("--mode", default="both", choices=["both", "invariant-only", "full-diff"])
    ap.add_argument("--case", default=None, help="run only this case id")
    ap.add_argument("--ceiling-only", action="store_true",
                    help="fast: measure only the detection ceiling on changed files")
    args = ap.parse_args()

    with open(HERE / "manifest.toml", "rb") as fh:
        man = tomllib.load(fh)
    cases = [c for c in man.get("case", []) if not args.case or c["id"] == args.case]

    rows = []
    for c in cases:
        try:
            rows.append(ceiling_only(c, args.repos_dir, man) if args.ceiling_only
                        else run_case(c, args.repos_dir, args.mode, man))
        except Exception as e:
            rows.append({"id": c["id"], "scope": c.get("scope", "?"),
                         "cwe": c.get("cwe", ""), "kind": c["kind"], "error": repr(e)})
    w = max((len(r["id"]) for r in rows), default=8)
    for r in rows:
        extra = r.get("error") or "  ".join(
            f"{k}={r[k]}" for k in ("ceiling", "invariant-only", "full-diff") if k in r)
        print(f"{r['id']:<{w}}  [{r['scope']:>3}] {r.get('cwe',''):<8} {extra}")

    # ceiling summary (in-scope reintroduction): how many bugs the engine detects at all
    ceil_rows = [r for r in rows if r.get("kind", "").startswith("reintroduction")
                 and r.get("scope") == "in" and "ceiling" in r]
    if ceil_rows:
        det = sum(1 for r in ceil_rows if r["ceiling"] == "detectable")
        print(f"[ceiling] in-scope reintroduction detectable: {det}/{len(ceil_rows)}")
        by_class = defaultdict(lambda: [0, 0])
        for r in rows:
            if r.get("kind", "").startswith("reintroduction") and "ceiling" in r:
                b = by_class[r.get("cwe", "?")]
                b[1] += 1
                b[0] += 1 if r["ceiling"] == "detectable" else 0
        for cwe, (d, n) in sorted(by_class.items()):
            print(f"         {cwe}: {d}/{n} detectable")
    # summary for in-scope reintroduction cases
    for m in ("invariant-only", "full-diff"):
        inscope = [r for r in rows if r["kind"].startswith("reintroduction")
                   and r["scope"] == "in" and m in r]
        if inscope:
            caught = sum(1 for r in inscope if r[m].startswith("CAUGHT"))
            print(f"[{m}] in-scope reintroduction catch: {caught}/{len(inscope)}")


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent.parent))
    main()
