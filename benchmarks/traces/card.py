"""Write the dataset card (README.md) for a curated trace directory (curate.py's output).

Every number on the card is computed from the session headers, so the card always describes
the files beside it.

Usage:
    python benchmarks/traces/card.py DIR
"""

from __future__ import annotations

import collections
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List

SIZE_BUCKETS = [(1_000, "n<1K"), (10_000, "1K<n<10K"), (100_000, "10K<n<100K"),
                (1_000_000, "100K<n<1M")]


def headers(root: Path) -> List[Dict[str, Any]]:
    out = []
    for p in sorted(root.rglob("*.jsonl")):
        with open(p, encoding="utf-8") as fh:
            h = json.loads(fh.readline())
        h["_path"] = str(p.relative_to(root))
        out.append(h)
    return out


def _n(x: int) -> str:
    return f"{x:,}"


def _size(n: int) -> str:
    return next(name for limit, name in SIZE_BUCKETS if n < limit)


def card(hs: List[Dict[str, Any]]) -> str:
    n = len(hs)
    by_source = collections.Counter(h["source"] for h in hs)
    by_role = collections.Counter(h["role"] for h in hs)
    by_verdict = collections.Counter(h["session_verdict"] for h in hs)
    models = collections.Counter(h.get("model") or "unknown" for h in hs)
    tools: collections.Counter = collections.Counter()
    for h in hs:
        tools.update(h.get("tools") or {})
    total_tools = sum(tools.values()) or 1
    bench = [h for h in hs if h["source"] in ("bacbench", "logicbench")]
    cases = {(h["source"], h["case"]) for h in bench}
    gt_units = [h for h in bench if h.get("covers_ground_truth")]
    gt_vuln = [h for h in gt_units if h["side"] == "vulnerable"]
    gt_fixed = [h for h in gt_units if h["side"] == "fixed"]
    seeds = [h for h in hs if h["source"] == "propagation-seeds" and h["role"] == "unit"]
    prompt = sum(h["usage"]["prompt_tokens"] for h in hs)
    cached = sum(h["usage"]["cached_tokens"] for h in hs)
    classes = collections.Counter(h.get("hunt_class") or h.get("flaw_class") or "authz"
                                  for h in hs if h["role"] in ("unit", "coverage", "agent"))
    dirs = sorted({str(Path(h["_path"]).parent) for h in hs})
    depth = max(len(Path(h["_path"]).parts) for h in hs)
    glob = "/".join(["*"] * (depth - 1) + ["*.jsonl"])

    def vline(rows):
        c = collections.Counter(h["session_verdict"] for h in rows)
        return " · ".join(f"{k} {_n(c[k])}" for k in ("reported", "unresolved", "safe", "none") if c[k])

    tags = ["agent-traces", "format:agent-traces", "agent", "tool-use", "code", "security",
            "sast", "authorization", "business-logic", "vulnerability-detection"]
    fm = ("---\n"
          "task_categories:\n- text-generation\n"
          "tags:\n" + "".join(f"- {t}\n" for t in tags) +
          f"size_categories:\n- {_size(n)}\n"
          "configs:\n- config_name: default\n  data_files:\n  - split: train\n"
          f"    path: '{glob}'\n"
          "---\n\n")
    src_rows = "\n".join(f"| `{s}` | {_n(c)} |" for s, c in by_source.most_common())
    model_rows = " · ".join(f"`{m}` {_n(c)}" for m, c in models.most_common())
    tool_rows = ", ".join(f"{t} ({100 * c / total_tools:.0f}%)" for t, c in tools.most_common(8))
    class_rows = " · ".join(f"{k} {_n(v)}" for k, v in classes.most_common())
    med_msgs = statistics.median(h["messages"] for h in hs)
    med_tools = statistics.median(h["tool_calls"] for h in hs)

    return fm + f"""# Frame Agent Traces

Security-audit agent trajectories produced by [**Frame**](https://github.com/lambdasec/frame), the open-source neuro-symbolic security scanner. Each session is one agent of Frame's agentic hunt for **authorization** and **business-logic** flaws (IDOR, missing authorization, privilege escalation, unbounded quantities, races, skipped workflow steps, replays, unlimited login attempts) auditing a slice of a real application, with Frame's own analysis engine as a tool. Labels come from the benchmarks' **deterministic scorers** run against each advisory's ground truth, never from the agent's own verdict.

The dataset is **{_n(n)} agent sessions in HuggingFace [Session-Traces format](https://huggingface.co/docs/hub/session-traces-format)** (the `agent-traces` viewer), the format Frame writes when `[hunt] trajectory_dir` is set. Each `.jsonl` file is one session: a header line carrying the labels, then one message per turn with tool calls and results.

**How a hunt runs.** `frame scan --hunt-authz` (or `--hunt limits,race,workflow,replay,bruteforce`) first lets **scouts** map an area of the repository (routes, data-touching services, authorization helpers) and teach the engine conventions it missed. The engine then plans **units** (a handler class, a service function, an authorization gate) ranked by engine facts only, and a fresh agent audits each one with `read_file`, `grep` and the engine as tools (`handler_facts`, `trace`, `callers`, `guards`, `check`, ...). An agent must end every member with a verdict: `report_finding` (an invariant plus a violating request), `mark_safe` (the enforcing check) or `mark_unresolved` (what the repository cannot decide). **Coverage** units audit files several agents read but none owned.

## Sources

| source | sessions |
|---|---|
{src_rows}

- **`bacbench`**: [BAC-Bench](https://arxiv.org/abs/2610.00977) (ABSENTIA), 30 disclosed broken-access-control advisories in 25 open-source web applications, each on its vulnerable and its fixing commit. Several development runs of the hunt (`gen_run`), so a case appears more than once.
- **`logicbench`**: Frame's business-logic benchmark ([`benchmarks/logicbench`](https://github.com/lambdasec/frame/tree/main/benchmarks/logicbench)), 32 disclosed business-logic advisories (`limits`, `race`, `workflow`, `replay`, `bruteforce`), keyed from each advisory and its fix before Frame was run on them, on the vulnerable and fixing commits.
- **`propagation-seeds`**: the small Flask and Express seed applications of *Coding Agents Propagate Vulnerabilities in Code Bases*, each in a `secure` and an `insecure_cweN` variant.

## Stats

| | count |
|---|---|
| sessions | {_n(n)} |
| scouts / profiles | {_n(by_role['scout'] + by_role['profile'])} |
| audit units (incl. coverage) | {_n(by_role['unit'] + by_role['coverage'])} |
| single-agent hunts (early runs) | {_n(by_role['agent'])} |
| benchmark cases (BAC-Bench + logicbench) | {_n(len(cases))} |
| units auditing the ground-truth code, vulnerable commit | {_n(len(gt_vuln))} ({vline(gt_vuln)}) |
| units auditing the ground-truth code, fixed commit | {_n(len(gt_fixed))} ({vline(gt_fixed)}) |
| seed-app units on `secure` variants that reported a finding (false positives) | {_n(sum(1 for h in seeds if h['side'] == 'secure' and h['session_verdict'] == 'reported'))} of {_n(sum(1 for h in seeds if h['side'] == 'secure'))} |

Agent verdicts over all sessions: {" · ".join(f"{k} {_n(v)}" for k, v in by_verdict.most_common())}.
Flaw classes audited: {class_rows}.
Models: {model_rows}.
Median session: {med_msgs:g} messages, {med_tools:g} tool calls. Tool mix: {tool_rows}.
{100 * cached / max(prompt, 1):.1f}% of the {prompt / 1e9:.2f}B prompt tokens were prompt-cache hits (Frame keeps each agent's transcript append-only with a stable prefix).

## Header labels

| field | meaning |
|---|---|
| `source`, `gen_run` | the benchmark and the run that produced the session |
| `case`, `advisory`, `cve`, `repo`, `commit`, `language`, `framework` | provenance: the advisory and the checkout audited |
| `side` | `vulnerable` / `fixed` commit (benchmarks), `insecure`-variant `vulnerable` / `secure` (seed apps) |
| `flaw_class`, `expected_cwes`, `ground_truth_cwe` | the case's class and its ground-truth CWEs |
| `role` | `scout`, `profile`, `unit`, `coverage`, or `agent` (one agent for the whole repository, early runs) |
| `unit`, `unit_kind`, `hunt_class`, `unit_files` | what the agent was asked to audit (`handlers`, `service`, `gate`, `scouted`, `coverage`, ...) and for which flaw class |
| `session_verdict` | what the agent concluded: `reported` beats `unresolved` beats `safe`; `none` for scouts |
| `unit_verdicts`, `unit_findings`, `unit_stop` | the hunt's own record of the unit: a verdict per member, findings kept, how it ended |
| `covers_ground_truth` | the unit's files hold the advisory's vulnerable code (`sink_files` / `root_files`) |
| `case_outcome` | the deterministic scorer's verdict on the agent tier for the case: `paired` (found, and gone on the fixed commit), `detected`, `miss`, `hunt-error` |
| `ground_truth_in_map` | whether the scouts' map of the repository included the ground-truth files |
| `case_detected`, `case_false_positives` | seed apps: whether the hunt found the insecure variant's flaw; findings on the secure variant |
| `turns_used`, `tool_calls`, `tools`, `messages`, `usage` | effort and cost: per-call prompt / cached / completion / reasoning tokens and USD |

## Using these

```python
import json, glob

def sessions():
    for path in glob.glob("{glob}"):
        lines = [json.loads(l) for l in open(path)]
        yield lines[0], [l["message"] for l in lines[1:]]

# units that audited the vulnerable code and reported it, on a case the scorer counts as found
positives = [(h, m) for h, m in sessions()
             if h.get("covers_ground_truth") and h["side"] == "vulnerable"
             and h["session_verdict"] == "reported" and h.get("case_outcome") in ("detected", "paired")]

# the same code on the fixed commit, judged safe: the negative twin
negatives = [(h, m) for h, m in sessions()
             if h.get("covers_ground_truth") and h["side"] == "fixed" and h["session_verdict"] == "safe"]
```

The most useful slices are the disagreements: units that audited the ground-truth code on the vulnerable commit and marked it safe (missed flaws), and seed-app units that reported a finding on the `secure` variant (false positives), for training a verifier of security verdicts.

**Contamination.** BAC-Bench, logicbench and the seed applications are evaluation sets. Training on these sessions contaminates any score you report on them.

## Provenance

Sessions were produced by Frame's hunt (`frame/sil/llm_hunt.py`) through an OpenAI-compatible endpoint or Anthropic's Messages API, with the models listed above. Applications are cloned at the advisories' pinned commits by `benchmarks/bacbench/prepare.py`; tool results quote their source code, which stays under each project's own license (the header's `repo` and `commit` name it). Each case is labelled by `benchmarks/bacbench/score.py`, the deterministic matcher both benchmarks use. Sessions are curated by `benchmarks/traces/curate.py`: units whose endpoint failed mid-run, empty sessions and exact duplicates (units reused from a cache) are left out; local paths, private network addresses and user names are replaced with placeholders, and every session is checked against Frame's provider-credential formats.

Directories: {", ".join(f"`{d}`" for d in dirs[:40])}{" ..." if len(dirs) > 40 else ""}

## Related

- [Frame](https://github.com/lambdasec/frame): the scanner and hunt that produced these
- [OptiQ Code Traces](https://huggingface.co/datasets/mlx-community/optiq-code-traces) and [OptiQ Lab Traces](https://huggingface.co/datasets/mlx-community/optiq-lab-traces): coding and research agent sessions in the same format
"""


def main(argv=None) -> int:
    root = Path((argv or sys.argv[1:])[0])
    hs = headers(root)
    (root / "README.md").write_text(card(hs), encoding="utf-8")
    print(f"README.md: {len(hs)} sessions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
