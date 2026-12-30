"""Change check: learn a codebase's data invariants from the state before a change,
scan the state after it, and report only the violations the change newly introduces.

A `requires` invariant learned from a tree is a convention a strong majority of that
tree's sites already follow. Scanning the same tree flags the minority that break it --
including sites that were already there and are not this change's fault. The change
check removes that noise by construction: it learns the rules from the *before* state,
scans *both* states with them, and reports a finding on the *after* state only when no
matching finding existed on the *before* state. A helper that has always indexed without
a local bound check is in both scans and drops out; a guard a commit removes produces a
finding that has no match before the change, so it is reported.

No rule is written to the project and no scan is changed on its own -- the learned pack
lives in a temporary directory for the duration of the check."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class ChangeCheck:
    language: str
    rules: Dict[str, List[dict]] = field(default_factory=dict)
    before_findings: int = 0
    after_findings: int = 0
    new_findings: List["object"] = field(default_factory=list)   # Vulnerability
    # The subset of new_findings that came from a learned `requires` invariant (sink_type
    # `invariant:...`), kept apart so an invariant lead is never mixed with the engine's
    # solver-verified structural findings when the result is reported (tiering).
    new_invariant_findings: List["object"] = field(default_factory=list)
    fixed: int = 0                    # before-only findings a change silenced (a guard added)
    scanned_before: int = 0
    scanned_after: int = 0

    @property
    def learned(self) -> int:
        return sum(len(c) for c in self.rules.values())


def _is_invariant(v) -> bool:
    return (getattr(v, "sink_type", None) or "").startswith("invariant:")


def _findings(results, *, invariant_only: bool) -> List["object"]:
    """Flatten a scan's findings. With `invariant_only` (legacy behaviour) keep only the
    learned-invariant findings; otherwise keep ALL findings, so the change diff sees the
    engine's structural/solver findings (overflow, uninitialised, out-of-bounds, double
    free, ...) and not just the invariant layer -- the finding the engine already produces
    is no longer thrown away before the before/after diff."""
    out = []
    for r in results:
        for v in list(r.vulnerabilities):
            if (not invariant_only) or _is_invariant(v):
                out.append(v)
    return out


def _scan_with_rules(tree: str, pack_paths: List[str], language: str,
                     use_builtin_packs: bool):
    """Scan one tree with the learned rules applied, fingerprints assigned against the
    tree's own root so a finding's identity does not depend on where it was scanned.

    `verify=True`: the change diff now consumes the engine's structural/solver findings,
    some of which (e.g. null deref) are decided by the incorrectness-checker verify pass,
    so it must run. The learned-invariant verdicts have their own solver calls regardless."""
    from frame.sil.scanner import FrameScanner, language_extensions
    from frame.sil.fingerprints import assign_fingerprints

    # `library_mode`: treat exported-function parameters as untrusted input, so the engine
    # has a taint source in library code that has no entry point of its own. This is the
    # recall lever that lets the overflow / out-of-bounds checks fire on a reintroduced bug;
    # it is only safe because the before/after diff cancels the stable findings it produces,
    # leaving the ones a change adds. It would be too noisy for a plain scan, which is why it
    # lives here and not in the default scanner configuration.
    scanner = FrameScanner(language=language, verify=True, library_mode=True,
                           packs=pack_paths, use_builtin_packs=use_builtin_packs)
    # Resolve the tree so a finding's location (which the scanner resolves) and the
    # fingerprint root agree: on macOS a temp dir is `/var/...` but resolves to
    # `/private/var/...`, and an unresolved root would leave every `path` absolute and
    # make a stable finding look new in the before/after diff.
    root = Path(os.path.realpath(tree))
    results = scanner.scan_directory(
        str(root), pattern=None, extensions=language_extensions(language),
        project_root=root)
    assign_fingerprints(results, root)
    return results


def run(before_dir: str, after_dir: str, *, language: str = "c", min_sites: int = 3,
        threshold: float = 0.6, use_builtin_packs: bool = True, proposer=None,
        invariant_only: bool = False) -> ChangeCheck:
    """Learn invariants from `before_dir`, scan both trees, and return the findings the
    after state has that the before state did not (`ChangeCheck.new_findings`).

    By default the diff spans the FULL engine finding set: the learned `requires`
    invariants are applied (so their findings are present), but the structural/solver
    findings the engine already produces -- integer overflow, uninitialised value,
    out-of-bounds, double free, use-after-free -- are diffed too, so a reintroduced bug the
    engine detects is reported even when no invariant was learned. Both scans always run
    (no short-circuit when nothing is mined), because a change can reintroduce a structural
    bug with no invariant involved. Pass `invariant_only=True` for the legacy
    invariant-only behaviour. `new_invariant_findings` tiers the invariant-sourced subset."""
    from frame.sil import invariant_mine
    from frame.sil.fingerprints import baseline_entry, match_findings

    scanned_before, proposals = invariant_mine.learn_from_tree(
        before_dir, language=language, threshold=threshold, min_sites=min_sites,
        proposer=proposer)
    out = ChangeCheck(language=language, rules=proposals, scanned_before=scanned_before)

    tmp = tempfile.mkdtemp(prefix="frame-change-")
    try:
        pack_paths = []
        for lang, cands in proposals.items():
            pth = os.path.join(tmp, f"learned-{lang}.toml")
            with open(pth, "w", encoding="utf-8") as fh:
                fh.write(invariant_mine.to_pack_toml(lang, cands))
            pack_paths.append(pth)

        before = _findings(
            _scan_with_rules(before_dir, pack_paths, language, use_builtin_packs),
            invariant_only=invariant_only)
        after = _findings(
            _scan_with_rules(after_dir, pack_paths, language, use_builtin_packs),
            invariant_only=invariant_only)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    out.before_findings = len(before)
    out.after_findings = len(after)

    prior_by_path: Dict[str, List[dict]] = defaultdict(list)
    for v in before:
        prior_by_path[v.path].append(baseline_entry(v))
    after_by_path: Dict[str, List["object"]] = defaultdict(list)
    for v in after:
        after_by_path[v.path].append(v)

    new: List["object"] = []
    matched_prior = 0
    for path, curr in after_by_path.items():
        m = match_findings(prior_by_path.get(path, []), curr)
        new.extend(m.unmatched_current)
        matched_prior += len(m.pairs)
    out.new_findings = new
    out.new_invariant_findings = [v for v in new if _is_invariant(v)]
    # A before-state finding with no match after it is one the change silenced -- a guard
    # the commit added. (Paths only in `before` are wholly removed files; count those too.)
    out.fixed = len(before) - matched_prior
    return out


# --- git materialisation -------------------------------------------------------------

class GitError(Exception):
    pass


def _git(repo: str, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", repo, *args], check=True,
                              capture_output=True, text=True).stdout.strip()
    except FileNotFoundError:
        raise GitError("git is not installed")
    except subprocess.CalledProcessError as e:
        raise GitError((e.stderr or e.stdout or "").strip() or f"git {' '.join(args)} failed")


def materialize(repo: str, ref: str, dest: str) -> str:
    """Write the tree of `ref` in `repo` into `dest` (created). Uses `git archive`, so
    the working tree and index are untouched and no checkout runs."""
    _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}")   # fail early on a bad ref
    os.makedirs(dest, exist_ok=True)
    try:
        proc = subprocess.run(["git", "-C", repo, "archive", ref], check=True,
                              capture_output=True)
    except subprocess.CalledProcessError as e:
        raise GitError((e.stderr or b"").decode("utf-8", "replace").strip()
                       or f"git archive {ref} failed")
    tar = subprocess.run(["tar", "-x", "-C", dest], input=proc.stdout,
                         capture_output=True)
    if tar.returncode != 0:
        raise GitError(tar.stderr.decode("utf-8", "replace").strip() or "tar failed")
    return dest


def run_git(repo: str, base: str, head: Optional[str] = None, *, language: str = "c",
            min_sites: int = 3, threshold: float = 0.6, use_builtin_packs: bool = True,
            proposer=None, invariant_only: bool = False) -> ChangeCheck:
    """Change check between two git refs of `repo`. `head` defaults to the working tree."""
    tmp = tempfile.mkdtemp(prefix="frame-change-git-")
    try:
        before = materialize(repo, base, os.path.join(tmp, "before"))
        after = (materialize(repo, head, os.path.join(tmp, "after"))
                 if head is not None else repo)
        return run(before, after, language=language, min_sites=min_sites,
                   threshold=threshold, use_builtin_packs=use_builtin_packs,
                   proposer=proposer, invariant_only=invariant_only)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
