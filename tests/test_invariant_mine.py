"""Mining C/C++ `requires` invariants from a codebase's own evidence
(frame/sil/invariant_mine.py): a rule is learned from the majority of a field's frees,
never the one buggy site, and the proposed pack loads and flags that minority."""

from frame.sil.scanner import FrameScanner
from frame.sil.translator import SILTranslator
from frame.sil import invariant_mine as mine
from frame.sil.packs import PackSet


def _mine(src, **kw):
    prog = FrameScanner(language="c")._get_frontend("c").translate(src, "t.c")
    tr = SILTranslator(prog)
    tr.record_c_invariant_facts = True
    tr.translate_program()
    return prog, mine.mine(prog, **kw)


_STRUCT = "struct S { int len; char *pdata; };\n"


def test_proposes_a_rule_the_majority_follows():
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    ) + "void bug(struct S *s){ free(s->pdata); }\n"
    _, cands = _mine(src, min_sites=3)
    assert len(cands) == 1
    c = cands[0]
    assert c["subject"] == "pdata"
    assert c["when"] == {"var": "len", "op": "lt", "value": 0, "required": True}
    assert c["_evidence"] == {"sites": 4, "followers": 3, "violations": 1}


def test_will_not_learn_from_a_minority():
    # Only one free follows the guard; the rest do not -- below the threshold, so no rule.
    src = _STRUCT + "void a(struct S *s){ if (s->len < 0) { free(s->pdata); } }\n" + "".join(
        f"void b{i}(struct S *s){{ free(s->pdata); }}\n" for i in range(3)
    )
    _, cands = _mine(src, threshold=0.6, min_sites=3)
    assert cands == []


def test_no_rule_without_a_violation():
    # Every free follows the guard: a true rule, but it has no teeth here, so not proposed.
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    )
    _, cands = _mine(src, min_sites=3)
    assert cands == []


def test_respects_min_sites():
    src = _STRUCT + "void a(struct S *s){ if (s->len < 0) { free(s->pdata); } }\n" \
                  + "void bug(struct S *s){ free(s->pdata); }\n"
    _, cands = _mine(src, min_sites=3)
    assert cands == []


def test_no_rule_without_any_guard_evidence():
    src = _STRUCT + "".join(f"void g{i}(struct S *s){{ free(s->pdata); }}\n" for i in range(4))
    _, cands = _mine(src, min_sites=3)
    assert cands == []


def test_proposed_pack_loads_and_is_a_requires_rule(tmp_path):
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    ) + "void bug(struct S *s){ free(s->pdata); }\n"
    _, cands = _mine(src, min_sites=3)
    toml = mine.to_pack_toml("c", cands)
    assert "_evidence" not in toml and "required = true" in toml and toml.count("[[invariant]]") == 1
    path = tmp_path / "learned.toml"
    path.write_text(toml)
    PackSet.build([str(path)], builtin=False)             # loads cleanly through the schema


def test_llm_proposal_passes_the_same_majority_guard():
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    ) + "void bug(struct S *s){ free(s->pdata); }\n"
    prog, _ = _mine(src, min_sites=3)

    def proposer(evidence):
        assert evidence and evidence[0]["field"] == "pdata"    # the model sees the evidence
        return [
            {"id": "good", "operation": "free", "subject": "pdata",
             "when": {"var": "len", "op": "lt", "value": 0}, "cwe": "CWE-415", "description": "tag"},
            {"id": "hallucinated", "operation": "free", "subject": "pdata",
             "when": {"var": "len", "op": "gt", "value": 99, "required": True}},
            {"operation": "free"},          # malformed: dropped by the schema
            "not a dict",                   # dropped
        ]

    kept = mine.propose(prog, proposer, min_sites=3)
    assert [c["id"] for c in kept] == ["good"]
    assert kept[0]["when"]["required"] is True                 # tag rules default to required
    assert kept[0]["_evidence"]["violations"] == 1


def test_llm_candidate_array_parsing():
    reply = ('Here is my analysis. ```json\n[{"id": "r", "operation": "free", '
             '"subject": "p", "when": {"var": "n", "op": "lt", "value": 0}}]\n``` done')
    cands = mine._parse_candidate_array(reply)
    assert len(cands) == 1 and cands[0]["subject"] == "p"
    assert mine._parse_candidate_array("no json here") == []
    assert mine._parse_candidate_array('[{"a": "with ] bracket"}]')[0]["a"] == "with ] bracket"


def test_llm_proposer_tolerates_a_dead_endpoint():
    class _Dead:
        def detect_complete(self, messages):
            raise RuntimeError("endpoint unreachable")
    assert mine.llm_proposer(_Dead())([{"field": "p", "frees": 3, "guards": []}]) == []


def test_cli_learn_invariants_writes_a_loadable_pack(tmp_path):
    (tmp_path / "a.c").write_text(_STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    ))
    (tmp_path / "b.c").write_text(_STRUCT + "void bug(struct S *s){ free(s->pdata); }\n")
    out = tmp_path / "learned.toml"
    from frame.cli import main
    rc = main(["learn-invariants", str(tmp_path), "--min-sites", "3", "-o", str(out)])
    assert rc == 0 and out.exists()
    text = out.read_text()
    assert "free-pdata-only-when-len-lt-0" in text
    PackSet.build([str(out)], builtin=False)              # loads cleanly
