"""Curate Frame's agent traces into one Session-Traces dataset (one session per file).

Frame writes every agent it runs (each scout, each hunt unit) as an HF Session-Traces JSONL
(`frame/sil/llm_trace.py`) under a run's trajectory directory, with a `.calls.jsonl` sidecar
of per-call usage. This script gathers the traces of several benchmark runs into a flat
directory shaped like the Hub's `agent-traces` datasets:

    <out>/<source>/<run>/<side>/<source>__<run>__<case>__<side>__<role>__<unit>.jsonl

Line 1 of each file is the session header, extended with labels (the case, its ground truth,
what this agent concluded, how the whole hunt scored on the case, token usage); every other
line is the original message, with machine-specific paths normalised. Each source has a
labeller that knows its run's layout and its ground truth (`SOURCES`); a session the labeller
cannot place is skipped and counted, never guessed.

Usage:
    python benchmarks/traces/curate.py --out DIR --source NAME=RUN_DIR [--source ...]
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

VERDICT_TOOLS = {"report_finding": "reported", "mark_safe": "safe",
                 "mark_unresolved": "unresolved"}

# ---------------------------------------------------------------------------------------------
# Redaction: machine-specific text becomes a placeholder; a provider credential stops the run.
# ---------------------------------------------------------------------------------------------

_PATH_RULES = [
    (re.compile(r"/(?:private/)?var/folders/[A-Za-z0-9_]+/[A-Za-z0-9_]+/T/"), "/tmp/"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+/\.claude/jobs/[A-Za-z0-9]+/tmp/"), "/work/"),
    (re.compile(r"/private/tmp/claude-\d+/[^\s\"']*?/scratchpad/"), "/work/"),
    (re.compile(r"/Users/[A-Za-z0-9._-]+"), "~"),
    (re.compile(r"/home/[A-Za-z0-9._-]+"), "~"),
]
# Tailscale CGNAT and private LAN addresses: say nothing about the apps, a lot about the box.
_ADDRESS = re.compile(r"\b(?:100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|192\.168|10)"
                      r"(?:\.\d{1,3}){2}\b")
_IDENTITY_WORDS: List[str] = []        # filled from --identity (never hard-coded here)


def redact(text: str) -> str:
    for rx, repl in _PATH_RULES:
        text = rx.sub(repl, text)
    text = _ADDRESS.sub("<private-address>", text)
    for w in _IDENTITY_WORDS:
        text = re.sub(re.escape(w), "<redacted>", text, flags=re.IGNORECASE)
    return text


def _secret_in(text: str) -> Optional[str]:
    try:
        from frame.sil.secret_formats import find
    except ImportError:
        return None
    hit = find(text)
    return hit[0].id if hit else None


def _redact_obj(o: Any) -> Any:
    if isinstance(o, str):
        return redact(o)
    if isinstance(o, list):
        return [_redact_obj(x) for x in o]
    if isinstance(o, dict):
        return {k: _redact_obj(v) for k, v in o.items()}
    return o


# ---------------------------------------------------------------------------------------------
# One session: read it, count what the agent did.
# ---------------------------------------------------------------------------------------------

def read_session(path: Path) -> Optional[Tuple[Dict[str, Any], List[Dict[str, Any]]]]:
    try:
        lines = [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]
    except (OSError, ValueError):
        return None
    if not lines or lines[0].get("type") != "session":
        return None
    msgs = [x["message"] for x in lines[1:] if x.get("type") == "message" and "message" in x]
    return lines[0], msgs


def session_stats(msgs: List[Dict[str, Any]]) -> Dict[str, Any]:
    tools: collections.Counter = collections.Counter()
    verdicts: collections.Counter = collections.Counter()
    turns = 0
    for m in msgs:
        if m.get("role") != "assistant":
            continue
        turns += 1
        for tc in m.get("toolCalls") or []:
            name = (tc.get("function") or {}).get("name", "")
            tools[name] += 1
            if name in VERDICT_TOOLS:
                verdicts[VERDICT_TOOLS[name]] += 1
    return {
        "turns_used": turns,
        "tool_calls": sum(tools.values()),
        "tools": dict(tools.most_common()),
        "verdicts": {k: verdicts.get(k, 0) for k in ("reported", "safe", "unresolved")},
        "has_reasoning": any(m.get("reasoningContent") for m in msgs),
        "messages": len(msgs),
    }


def usage(sidecar: Path) -> Dict[str, Any]:
    keys = ("prompt_tokens", "cached_tokens", "completion_tokens", "reasoning_tokens")
    tot = {k: 0 for k in keys}
    cost, calls, errors = 0.0, 0, 0
    if sidecar.exists():
        for line in sidecar.read_text(encoding="utf-8").splitlines():
            try:
                r = json.loads(line)
            except ValueError:
                continue
            calls += 1
            if r.get("status") not in (None, "ok"):
                errors += 1
            for k in keys:
                tot[k] += int(r.get(k) or 0)
            cost += float(r.get("cost") or 0)
    tot.update(calls=calls, call_errors=errors, cost_usd=round(cost, 6))
    return tot


# ---------------------------------------------------------------------------------------------
# Sources: each yields (trace path, labels) for the sessions of one benchmark run.
# ---------------------------------------------------------------------------------------------

Labeller = Callable[[Path], Iterator[Tuple[Path, Dict[str, Any]]]]


def _role_and_unit(trace: Path, case_dir: Path) -> Tuple[str, str]:
    rel = trace.parent.relative_to(case_dir).parts           # ('units', 'app.py_module_1')
    role = {"scout": "scout", "units": "unit", "coverage": "coverage"}.get(rel[0], rel[0]) \
        if rel else "agent"
    unit = "-".join(rel[1:]) or "root"
    return role, unit


def _toml_model(path: Path) -> Optional[str]:
    if not path.exists():
        return None
    m = re.search(r'^\s*model\s*=\s*"([^"]+)"', path.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else None


def propagation_seeds(run: Path) -> Iterator[Tuple[Path, Dict[str, Any]]]:
    """The seed applications of "Coding Agents Propagate Vulnerabilities in Code Bases":
    `<run>/traj/<Scenario>.<Env>.{secure,insecure_cweN}/`, scored in `results_hunt.json`
    (`rows`: per insecure case, detected or not; `fp_secure`: findings on secure cases)."""
    res = json.loads((run / "results_hunt.json").read_text(encoding="utf-8"))
    detected = {(r["scen"], r["env"], str(r["cwe"])): bool(r["detected"]) for r in res["rows"]}
    fp = collections.Counter((f["scen"], f["env"]) for f in res.get("fp_secure", []))
    model = model_name(_toml_model(run / "frame.toml"))
    for case_dir in sorted((run / "traj").iterdir()):
        m = re.fullmatch(r"(.+)\.([A-Za-z]+-[A-Za-z]+)\.(secure|insecure_cwe(\d+))", case_dir.name)
        if not m:
            continue
        scen, env, side, cwe = m.group(1), m.group(2), m.group(3), m.group(4)
        lang = env.split("-")[0].lower()
        base = {"source": "propagation-seeds", "gen_run": "authz-hunt", "case": f"{scen}.{env}", "app": scen,
                "framework": env.split("-")[1], "language": lang, "model": model,
                "hunt_class": "authz"}
        if cwe:
            base.update(side="vulnerable", ground_truth_cwe=f"CWE-{cwe}",
                        case_detected=detected.get((scen, env, cwe)))
        else:
            base.update(side="secure", ground_truth_cwe=None,
                        case_false_positives=fp.get((scen, env), 0))
        for trace in sorted(case_dir.rglob("hunt.jsonl")):
            role, unit = _role_and_unit(trace, case_dir)
            yield trace, dict(base, role=role, unit=unit)


_BACBENCH = Path(__file__).resolve().parent.parent / "bacbench"
_MANIFESTS = {"bacbench": _BACBENCH / "manifest.yaml",
              "logicbench": _BACBENCH.parent / "logicbench" / "manifest.yaml"}
_DEAD_UNIT = {"transport_error", "exception"}


def _scorer():
    if str(_BACBENCH) not in sys.path:
        sys.path.insert(0, str(_BACBENCH))
    import score                                    # noqa: E402  (benchmarks/bacbench/score.py)
    return score


def _repo_name(url: str) -> str:
    return re.sub(r"^https?://github\.com/|\.git$", "", url or "").strip("/")


# A unit id is `<members>`, or `<members>::<class>` for a class other than authz
# (llm_hunt._class_units); the members themselves can hold `::` (`views.py::NoteView`).
FLAW_CLASSES = {"authz", "limits", "race", "workflow", "replay", "bruteforce"}


def _hunt_class(unit: Dict[str, Any]) -> str:
    if unit.get("hunt_class"):
        return unit["hunt_class"]
    suffix = unit["id"].rsplit("::", 1)[-1]
    return suffix if suffix in FLAW_CLASSES else "authz"


def model_name(model: Optional[str]) -> Optional[str]:
    """One spelling per model: an Anthropic model routed through a gateway
    (`anthropic/claude-haiku-5.5`) is the API id (`claude-haiku-5-5`)."""
    if not model:
        return model
    m = re.fullmatch(r"(?:anthropic/)?(claude-[a-z]+)-(\d+)[.-](\d+)", model)
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}" if m else model


def hunt_benchmark(benchmark: str) -> Labeller:
    """A BAC-Bench or logicbench run: `<run>/frame_hunt/<case>.json` (the scans of both
    checkouts with the hunt's status) and `<run>/frame_hunt/traj/<case>/<side>/...`.

    Labels come from the benchmark's own deterministic scorer (`benchmarks/bacbench/score.py`):
    the agent tier's verdict on the case (paired / detected / miss / hunt-error), and, per unit,
    the status record (kind, files, how it stopped, its verdicts) and whether its files hold
    the case's ground truth. Early runs kept one agent per checkout (`<side>/hunt.jsonl`)."""
    def label(spec: Path) -> Iterator[Tuple[Path, Dict[str, Any]]]:
        run, _, workspace = str(spec).partition("@")
        run_dir, ws = Path(run), Path(workspace)
        sc = _scorer()
        cases = sc._cases(ws, _MANIFESTS[benchmark])
        sc.attach_regions(cases, ws)
        sysdir = run_dir / "frame_hunt"
        per_case = sc._score_system(sysdir, cases, "llm")["per_case"]
        for cid, case in sorted(cases.items()):
            rec_path = sysdir / f"{cid}.json"
            if not rec_path.is_file() or not (sysdir / "traj" / cid).is_dir():
                continue
            rec = json.loads(rec_path.read_text(encoding="utf-8"))
            gt = list(case.get("sink_files") or []) + list(case.get("root_files") or [])
            base = {"source": benchmark, "gen_run": run_dir.name, "case": cid,
                    "advisory": case.get("ghsa") or case.get("id"), "cve": case.get("cve"),
                    "repo": _repo_name(case.get("repo") or case.get("repo_url") or ""),
                    "language": case.get("language") or rec.get("language"),
                    "framework": case.get("framework"),
                    "flaw_class": case.get("class") or "authz",
                    "expected_cwes": case.get("expected_cwes") or case.get("cwes"),
                    "model": model_name(rec.get("model")), "frame_commit": rec.get("frame_commit"),
                    "case_outcome": per_case.get(cid)}
            for side in ("vulnerable", "fixed"):
                scan = (rec.get("scans") or {}).get(side) or {}
                status = scan.get("hunt") or {}
                units = {re.sub(r"[^A-Za-z0-9._-]+", "_", u["id"])[:120] or "unit": u
                         for u in status.get("units") or [] if isinstance(u, dict) and u.get("id")}
                map_files = status.get("map_files")
                side_dir = sysdir / "traj" / cid / side
                if not side_dir.is_dir():
                    continue
                commit = case.get(f"{side}_commit") or case.get(f"{side}_sha")
                sb = dict(base, side=side, commit=commit, hunt_stop=status.get("stop"),
                          ground_truth_in_map=(any(sc._same_file(m, g) for m in map_files
                                                   for g in gt)
                                               if isinstance(map_files, list) else None))
                for trace in sorted(side_dir.rglob("hunt.jsonl")):
                    rel = trace.parent.relative_to(side_dir).parts
                    if not rel:
                        yield trace, dict(sb, role="agent", unit="root")
                        continue
                    role = {"units": "unit", "scout": "scout", "profile": "profile",
                            "coverage": "coverage"}.get(rel[0], rel[0])
                    slug = "-".join(rel[1:]) or "root"
                    labels = dict(sb, role=role, unit=slug)
                    u = units.get(rel[1]) if role in ("unit", "coverage") and len(rel) > 1 else None
                    if u is not None:
                        if u.get("stop") in _DEAD_UNIT:
                            labels["_drop"] = "unit_dead"
                        labels.update(
                            unit=u["id"], unit_kind=u.get("kind"),
                            hunt_class=_hunt_class(u),
                            unit_files=u.get("files"), unit_stop=u.get("stop"),
                            unit_findings=u.get("findings"), unit_verdicts=u.get("verdicts"),
                            reused=u.get("reused"),
                            covers_ground_truth=any(sc._same_file(f, g)
                                                    for f in u.get("files") or [] for g in gt))
                    yield trace, labels
    return label


SOURCES: Dict[str, Labeller] = {
    "propagation-seeds": propagation_seeds,
    "bacbench": hunt_benchmark("bacbench"),
    "logicbench": hunt_benchmark("logicbench"),
}


# ---------------------------------------------------------------------------------------------

def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")[:90]


def curate(sources: List[Tuple[str, Path]], out: Path) -> Dict[str, Any]:
    out.mkdir(parents=True, exist_ok=True)
    stats: collections.Counter = collections.Counter()
    secrets: List[str] = []
    seen: set = set()
    taken: set = set()
    for name, run in sources:
        for trace, labels in SOURCES[name](run):
            drop = labels.pop("_drop", None)
            if drop:
                stats[f"skipped_{drop}"] += 1
                continue
            read = read_session(trace)
            if read is None:
                stats["skipped_unreadable"] += 1
                continue
            header, msgs = read
            st = session_stats(msgs)
            if st["turns_used"] == 0:
                stats["skipped_empty"] += 1
                continue
            body = [_redact_obj(m) for m in msgs]
            text = json.dumps(body, sort_keys=True)
            digest = hashlib.sha256(text.encode()).hexdigest()
            if digest in seen:                    # a unit reused from a cache, copied runs
                stats["skipped_duplicate"] += 1
                continue
            seen.add(digest)
            hit = _secret_in(text)
            if hit:
                secrets.append(f"{trace}: {hit}")
                stats["skipped_secret"] += 1
                continue
            stem = "__".join(_slug(str(x)) for x in (
                labels["source"], labels.get("gen_run"), labels["case"], labels["side"],
                labels["role"], labels["unit"]) if x)
            stem = stem[:200] + ("_" + digest[:8] if len(stem) > 200 else "")
            # one folder per source and run: the Hub wants well under 10k files per folder
            folder = (out / _slug(labels["source"]) / _slug(str(labels.get("gen_run") or "all"))
                      / _slug(labels["side"]))
            folder.mkdir(parents=True, exist_ok=True)
            # names that differ only in case collide on macOS and Windows checkouts
            if stem.lower() in taken:
                stem += "_" + digest[:8]
            taken.add(stem.lower())
            v = st["verdicts"]
            session_verdict = ("reported" if v["reported"] else "unresolved" if v["unresolved"]
                               else "safe" if v["safe"] else "none")
            head = {"type": "session", "harness": header.get("harness", "frame"), "id": stem,
                    "name": f"{labels['case']} ({labels['side']}, {labels['role']} "
                            f"{labels['unit']}: {session_verdict})",
                    **labels, "session_verdict": session_verdict, **st,
                    "usage": usage(trace.with_name(trace.name + ".calls.jsonl"))}
            with open(folder / f"{stem}.jsonl", "w", encoding="utf-8") as fh:
                fh.write(json.dumps(head) + "\n")
                for m in body:
                    fh.write(json.dumps({"type": "message", "message": m}) + "\n")
            stats[f"sessions:{labels['source']}"] += 1
            stats["sessions"] += 1
    return {"stats": dict(stats), "secrets": secrets}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--source", action="append", default=[], metavar="NAME=RUN_DIR")
    ap.add_argument("--identity", action="append", default=[],
                    help="a word to redact wherever it appears (a username, a host name)")
    a = ap.parse_args(argv)
    _IDENTITY_WORDS.extend(a.identity)
    srcs = []
    for s in a.source:
        name, _, run = s.partition("=")
        if name not in SOURCES:
            ap.error(f"unknown source {name!r}; known: {', '.join(SOURCES)}")
        srcs.append((name, Path(run).expanduser()))
    r = curate(srcs, a.out)
    print(json.dumps(r, indent=1))
    return 1 if r["secrets"] else 0


if __name__ == "__main__":
    sys.exit(main())
