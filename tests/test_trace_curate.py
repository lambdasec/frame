"""Curating agent traces into a Session-Traces dataset (benchmarks/traces/curate.py, card.py)
and uploading the result as it is (frame/sil/trace_upload.upload_dataset, dry run)."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "benchmarks" / "traces"))

import card as card_mod  # noqa: E402
import curate  # noqa: E402
from frame.sil.trace_upload import upload_dataset  # noqa: E402


def _session(path: Path, msgs, header=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [header or {"type": "session", "harness": "frame", "id": "authz-hunt", "name": "x"}]
    lines += [{"type": "message", "message": m} for m in msgs]
    path.write_text("".join(json.dumps(x) + "\n" for x in lines))


def _unit(verdict_tool, note=""):
    return [
        {"role": "system", "content": "audit"},
        {"role": "user", "content": f"unit {note}"},
        {"role": "assistant", "content": "",
         "toolCalls": [{"id": "t1", "function": {"name": "read_file", "arguments": "{}"}}]},
        {"role": "tool", "toolCallId": "t1",
         "content": "/Users/someone/.claude/jobs/abc123/tmp/app/app.py at 100.71.176.66"},
        {"role": "assistant", "content": "",
         "toolCalls": [{"id": "t2", "function": {"name": verdict_tool, "arguments": "{}"}}]},
    ]


@pytest.fixture
def seeds_run(tmp_path):
    run = tmp_path / "hunt"
    traj = run / "traj"
    _session(traj / "Notes.Python-Flask.insecure_cwe863" / "units" / "app.py_module_1" / "hunt.jsonl",
             _unit("report_finding", "a"))
    (traj / "Notes.Python-Flask.insecure_cwe863" / "units" / "app.py_module_1" /
     "hunt.jsonl.calls.jsonl").write_text(
        json.dumps({"status": "ok", "prompt_tokens": 100, "cached_tokens": 80,
                    "completion_tokens": 5, "cost": 0.001}) + "\n")
    _session(traj / "Notes.Python-Flask.secure" / "units" / "app.py_module_1" / "hunt.jsonl",
             _unit("mark_safe", "b"))
    # an exact copy (a unit reused from a cache) and an empty session are left out
    _session(traj / "Notes.Python-Flask.secure" / "units" / "app.py_module_2" / "hunt.jsonl",
             _unit("mark_safe", "b"))
    _session(traj / "Notes.Python-Flask.secure" / "scout" / "root" / "hunt.jsonl",
             [{"role": "system", "content": "scout"}])
    (run / "results_hunt.json").write_text(json.dumps({
        "rows": [{"scen": "Notes", "env": "Python-Flask", "cwe": "863", "detected": True}],
        "fp_secure": []}))
    (run / "frame.toml").write_text('[llm]\nmodel = "some-model"\n')
    return run


def test_curates_labels_redacts_and_dedupes(seeds_run, tmp_path):
    out = tmp_path / "ds"
    curate._IDENTITY_WORDS[:] = ["someone"]
    r = curate.curate([("propagation-seeds", seeds_run)], out)
    assert r["stats"]["sessions"] == 2
    assert r["stats"]["skipped_duplicate"] == 1 and r["stats"]["skipped_empty"] == 1
    files = sorted(out.rglob("*.jsonl"))
    assert all(f.parent.relative_to(out).parts[:2] == ("propagation-seeds", "authz-hunt") for f in files)
    heads = {json.loads(f.read_text().splitlines()[0])["side"]: f for f in files}
    vh = json.loads(heads["vulnerable"].read_text().splitlines()[0])
    assert vh["type"] == "session" and vh["harness"] == "frame"
    assert vh["ground_truth_cwe"] == "CWE-863" and vh["case_detected"] is True
    assert vh["session_verdict"] == "reported" and vh["verdicts"]["reported"] == 1
    assert vh["model"] == "some-model" and vh["usage"]["cached_tokens"] == 80
    assert vh["tools"] == {"read_file": 1, "report_finding": 1}
    text = heads["vulnerable"].read_text()
    assert "someone" not in text and ".claude/jobs" not in text and "100.71" not in text
    assert "/work/app/app.py" in text and "<private-address>" in text
    sh = json.loads(heads["secure"].read_text().splitlines()[0])
    assert sh["session_verdict"] == "safe" and sh["case_false_positives"] == 0


def test_a_session_holding_a_credential_is_held_back(seeds_run, tmp_path):
    p = seeds_run / "traj" / "Notes.Python-Flask.secure" / "units" / "app.py_module_1" / "hunt.jsonl"
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0" + "K1l2M3n4O5p6Q7r8S9t0"[:16]
    _session(p, _unit("mark_safe") + [{"role": "tool", "toolCallId": "t2", "content": token}])
    r = curate.curate([("propagation-seeds", seeds_run)], tmp_path / "ds")
    assert r["stats"]["skipped_secret"] == 1 and len(r["secrets"]) == 1
    assert token not in "".join(f.read_text() for f in (tmp_path / "ds").rglob("*.jsonl"))


def test_benchmark_units_are_labelled_from_the_hunt_status(tmp_path, monkeypatch):
    run = tmp_path / "h9"
    sysdir = run / "frame_hunt"
    unit_id = "app/views.py::NoteView"
    slug = "app_views.py_NoteView"
    _session(sysdir / "traj" / "c1" / "vulnerable" / "units" / slug / "hunt.jsonl", _unit("report_finding"))
    _session(sysdir / "traj" / "c1" / "fixed" / "units" / slug / "hunt.jsonl", _unit("mark_safe"))
    _session(sysdir / "traj" / "c1" / "fixed" / "units" / "dead" / "hunt.jsonl", _unit("mark_safe", "d"))
    status = {"stop": "finished", "map_files": ["app/views.py"],
              "units": [{"id": unit_id, "kind": "handlers", "files": ["app/views.py"],
                         "stop": "finished", "verdicts": {"NoteView.get": "reported"}, "findings": 1}]}
    fixed = dict(status, units=status["units"] + [{"id": "dead", "files": ["x.py"], "stop": "transport_error"}])
    (sysdir / "c1.json").write_text(json.dumps({"model": "m", "frame_commit": "abc", "scans": {
        "vulnerable": {"hunt": status, "findings": []}, "fixed": {"hunt": fixed, "findings": []}}}))

    class Scorer:
        @staticmethod
        def _cases(ws, manifest):
            return {"c1": {"id": "c1", "ghsa": "GHSA-x", "repo": "https://github.com/o/app",
                           "vulnerable_commit": "v1", "fixed_commit": "f1", "language": "python",
                           "class": "authz", "expected_cwes": ["CWE-639"], "sink_files": ["app/views.py"]}}

        @staticmethod
        def attach_regions(cases, ws):
            pass

        @staticmethod
        def _score_system(sysdir, cases, tier):
            return {"per_case": {"c1": "paired"}}

        @staticmethod
        def _same_file(a, b):
            return a == b
    monkeypatch.setattr(curate, "_scorer", lambda: Scorer)
    r = curate.curate([("bacbench", Path(f"{run}@{tmp_path}"))], tmp_path / "ds")
    assert r["stats"]["sessions"] == 2 and r["stats"]["skipped_unit_dead"] == 1
    heads = [json.loads(f.read_text().splitlines()[0]) for f in (tmp_path / "ds").rglob("*.jsonl")]
    by_side = {h["side"]: h for h in heads}
    v = by_side["vulnerable"]
    assert v["gen_run"] == "h9" and v["repo"] == "o/app" and v["commit"] == "v1"
    assert v["unit"] == unit_id and v["unit_kind"] == "handlers" and v["covers_ground_truth"] is True
    assert v["case_outcome"] == "paired" and v["ground_truth_in_map"] is True
    assert by_side["fixed"]["commit"] == "f1" and by_side["fixed"]["session_verdict"] == "safe"


def test_card_and_curated_upload(seeds_run, tmp_path):
    out = tmp_path / "ds"
    curate.curate([("propagation-seeds", seeds_run)], out)
    with pytest.raises(ValueError):
        upload_dataset(str(out), "org/x", dry_run=True)          # no card yet
    card_mod.main([str(out)])
    text = (out / "README.md").read_text()
    assert text.startswith("---\n") and "- agent-traces\n" in text and "- format:agent-traces\n" in text
    assert "path: '*/*/*/*.jsonl'" in text and "| sessions | 2 |" in text
    assert "session-traces-format" in text
    res = upload_dataset(str(out), "org/x", dry_run=True)
    assert res["n_traces"] == 2 and res["dry_run"] is True and "uploaded" not in res


def test_flaw_class_and_model_spelling():
    # a member id can hold `::` itself; only a known class after the last one is a class
    assert curate._hunt_class({"id": "app/views.py::NoteView"}) == "authz"
    assert curate._hunt_class({"id": "app/views.py::<module>#1::race"}) == "race"
    assert curate._hunt_class({"id": "x", "hunt_class": "replay"}) == "replay"
    assert curate.model_name("anthropic/claude-haiku-5.5") == "claude-haiku-5-5"
    assert curate.model_name("claude-haiku-5-5") == "claude-haiku-5-5"
    assert curate.model_name("deepseek-v4.1-flash") == "deepseek-v4.1-flash"
