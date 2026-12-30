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


def test_follows_a_local_copy_in_the_majority():
    """The json-c `pdata` shape: one free guarded directly, one through a local copy of the
    field, one unguarded (the bug). The copy counts as following the rule, so two of three
    sites follow and the rule is learned with the bug as the single violation."""
    src = (_STRUCT
           + "void a(struct S *s){ if (s->len < 0) { free(s->pdata); } }\n"
           + "void b(struct S *s){ int cur = s->len; if (cur < 0) { free(s->pdata); } }\n"
           + "void bug(struct S *s){ free(s->pdata); }\n")
    _, cands = _mine(src, min_sites=3)
    assert len(cands) == 1
    assert cands[0]["subject"] == "pdata"
    assert cands[0]["_evidence"]["followers"] == 2
    assert cands[0]["_evidence"]["violations"] == 1


def test_counts_source_sites_not_path_visits():
    """One free line reached on several paths is one site, not several. A single guarded free
    line visited on two paths plus one unguarded line is two source sites, so with
    `min_sites = 3` nothing is learned -- path-visit counting would have inflated it."""
    src = (_STRUCT
           + "void a(struct S *s, int k){ int x = 0; if (k > 0) { x = 1; } else { x = 2; }\n"
           + "  (void)x; if (s->len < 0) { free(s->pdata); } }\n"
           + "void bug(struct S *s){ free(s->pdata); }\n")
    _, cands = _mine(src, min_sites=3)
    assert cands == []


def test_will_not_learn_from_a_minority():
    # Only one free follows the guard; the rest do not -- below the threshold, so no rule.
    src = _STRUCT + "void a(struct S *s){ if (s->len < 0) { free(s->pdata); } }\n" + "".join(
        f"void b{i}(struct S *s){{ free(s->pdata); }}\n" for i in range(3)
    )
    _, cands = _mine(src, threshold=0.6, min_sites=3)
    assert cands == []


def test_rule_without_a_local_violation_is_still_learned():
    # Every free follows the guard and the tree has no counterexample. Learning is decoupled
    # from the target: a convention a strong majority already follow is a real rule even with
    # no local violation (the bug it catches may be in code scanned later), so it is proposed.
    # The old coupling (require a local violation) made a rule learnable only on a tree that
    # already contained a bug, and silent on the clean twin only by learning nothing.
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    )
    _, cands = _mine(src, min_sites=3)
    assert [c["id"] for c in cands] and all(c.get("operation") == "free" for c in cands)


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


_ARR = "struct A { int len; int *data; };\n"


def test_mines_an_initialized_range_read_rule():
    src = _ARR + "".join(
        f"int g{i}(struct A *s, int i){{ if (i < s->len) return s->data[i]; return 0; }}\n"
        for i in range(3)
    ) + "int bug(struct A *s, int i){ return s->data[i]; }\n"
    _, cands = _mine(src, min_sites=3)
    reads = [c for c in cands if c["operation"] == "read"]
    assert len(reads) == 1
    assert reads[0]["subject"] == "data"
    assert reads[0]["when"] == {"op": "lt", "bound": "len"}
    assert reads[0]["cwe"] == "CWE-125"
    assert reads[0]["_evidence"]["violations"] == 1


_TC = ("struct O { int t; };\nint is_ok(struct O *o);\nvoid use(struct O *o);\n")


def test_mines_a_type_check_before_use_rule():
    src = _TC + "".join(
        f"void g{i}(struct O *o){{ if (is_ok(o)) use(o); }}\n" for i in range(3)
    ) + "void bug(struct O *o){ use(o); }\n"
    _, cands = _mine(src, min_sites=3)
    calls = [c for c in cands if c["operation"] == "call"]
    assert len(calls) == 1
    assert calls[0]["call"] == ["use"]
    assert calls[0]["when"] == {"holds": "is_ok"}
    assert calls[0]["cwe"] == "CWE-843"
    assert calls[0]["_evidence"]["violations"] == 1


def test_read_and_call_rules_need_a_majority_too():
    # Most reads unbounded, most calls unchecked -> below threshold, nothing proposed.
    read_src = _ARR + "int a(struct A *s, int i){ if (i < s->len) return s->data[i]; return 0; }\n" \
        + "".join(f"int b{i}(struct A *s, int i){{ return s->data[i]; }}\n" for i in range(3))
    _, rc = _mine(read_src, threshold=0.6, min_sites=3)
    assert [c for c in rc if c["operation"] == "read"] == []
    call_src = _TC + "void a(struct O *o){ if (is_ok(o)) use(o); }\n" \
        + "".join(f"void b{i}(struct O *o){{ use(o); }}\n" for i in range(3))
    _, cc = _mine(call_src, threshold=0.6, min_sites=3)
    assert [c for c in cc if c["operation"] == "call"] == []


def test_all_three_forms_round_trip_through_the_pack_schema(tmp_path):
    src = (_ARR + "".join(f"int g{i}(struct A *s, int i){{ if (i < s->len) return s->data[i]; return 0; }}\n"
                          for i in range(3))
           + "int bug(struct A *s, int i){ return s->data[i]; }\n")
    _, cands = _mine(src, min_sites=3)
    toml = mine.to_pack_toml("c", cands)
    assert 'operation = "read"' in toml and "bound =" in toml
    path = tmp_path / "learned.toml"
    path.write_text(toml)
    PackSet.build([str(path)], builtin=False)


def test_llm_proposal_passes_the_same_majority_guard():
    src = _STRUCT + "".join(
        f"void g{i}(struct S *s){{ if (s->len < 0) {{ free(s->pdata); }} }}\n" for i in range(3)
    ) + "void bug(struct S *s){ free(s->pdata); }\n"
    prog, _ = _mine(src, min_sites=3)

    def proposer(evidence):
        assert evidence["frees"][0]["field"] == "pdata"        # the model sees the evidence
        assert "reads" in evidence and "calls" in evidence     # all three forms are offered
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


def test_llm_can_propose_a_read_rule_held_to_the_guard():
    # The model proposes a read bound; the majority guard (the engine over real sites) keeps
    # it because most reads follow it and one does not.
    src = _ARR + "".join(
        f"int g{i}(struct A *s, int i){{ if (i < s->len) return s->data[i]; return 0; }}\n"
        for i in range(3)
    ) + "int bug(struct A *s, int i){ return s->data[i]; }\n"
    prog, _ = _mine(src, min_sites=3)

    def proposer(evidence):
        assert evidence["reads"][0]["array"] == "data"
        return [{"id": "r", "operation": "read", "subject": "data",
                 "when": {"op": "lt", "bound": "len"}, "cwe": "CWE-125"}]

    kept = mine.propose(prog, proposer, min_sites=3)
    assert [c["id"] for c in kept] == ["r"] and kept[0]["operation"] == "read"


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
    assert mine.llm_proposer(_Dead())({"frees": [{"field": "p", "frees": 3, "guards": []}],
                                        "reads": [], "calls": []}) == []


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


def test_mined_invariant_ids_are_always_pack_valid():
    # Mined ids are built from real field and variable names (`p->len`, `buf[i]`), which hold
    # characters the pack schema rejects. _slug maps them into the id charset so a learned pack
    # never fails to load (a crash on real code, found running on libpng). Every id the schema
    # accepts matches this charset.
    import re
    from frame.sil.invariant_mine import _slug
    PAT = re.compile(r"^[A-Za-z0-9._-]+$")
    for raw in ("free-p->len-only-when-lt-p->cap", "read-buf[i]-only-when-index-lt-n",
                "call-obj->method-only-after-x != NULL", "weird  name!!", "", "--", "ok.name_1"):
        assert PAT.match(_slug(raw)), (raw, _slug(raw))
