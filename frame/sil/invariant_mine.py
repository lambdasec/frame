"""Propose C/C++ `requires` invariants from the evidence in a scan.

The rule for a data invariant is learned from the MAJORITY of an operation's sites, never
from the one buggy site that motivates it: a candidate is kept only when a strong majority
of the sites follow it (so a single wrong free does not teach "frees are always wrong"),
and the minority that break the kept rule are exactly the findings the engine then reports
when the rule is applied. The miner needs no model; a model proposer (see `propose`) feeds
its candidates through the same majority guard, so an LLM suggestion is held to the same
evidence bar. The output is a reviewable pack, not a silent engine change.

A scan records, per procedure, the call sites a C data invariant could be checked against
(`SILTranslator._note_c_invariant_site` -> `program.c_invariant_sites`): the freed lvalue
and the path condition in force. This module reads those, so it sees exactly what the
engine would check.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

from frame.sil import invariants as _inv

# A comparison atom as (sibling-field, op, int-value), e.g. ("len", "lt", 0).
Atom = Tuple[str, str, int]

_OP_NAME = {"Lt": "lt", "Le": "le", "Gt": "gt", "Ge": "ge", "Eq": "eq", "Neq": "ne"}


def _flatten_and(f) -> List[Any]:
    """The conjuncts of a formula: an `And` tree flattened to its leaves, else `[f]`."""
    from frame.core import ast as _ast
    out: List[Any] = []
    stack = [f]
    while stack:
        cur = stack.pop()
        if isinstance(cur, _ast.And):
            for child in (getattr(cur, "left", None), getattr(cur, "right", None)):
                if child is not None:
                    stack.append(child)
            # An And built with >2 operands may keep them in `conjuncts`/`args`.
            for attr in ("conjuncts", "args", "operands"):
                seq = getattr(cur, attr, None)
                if isinstance(seq, (list, tuple)):
                    stack.extend(seq)
        else:
            out.append(cur)
    return out


def _guard_atoms(pc: List[Any], base: str) -> List[Atom]:
    """Comparison atoms over a sibling field of `base` in the path condition: for each
    `<cmp>(Var("base->field"), Const(int))` a `(field, op, value)`. The relationship the
    engine can later check, read straight from the recorded facts."""
    from frame.core import ast as _ast
    out: List[Atom] = []
    for f in pc:
        for atom in _flatten_and(f):
            op = _OP_NAME.get(type(atom).__name__)
            if op is None:
                continue
            left, right = getattr(atom, "left", None), getattr(atom, "right", None)
            if not (isinstance(left, _ast.Var) and isinstance(right, _ast.Const)):
                continue
            val = getattr(right, "value", None)
            if not isinstance(val, int) or isinstance(val, bool):
                continue
            b, fld = _inv._path_base_trailing(str(left.name))
            if fld and (not base or b == base):
                out.append((fld, op, val))
    return out


def _free_groups(program) -> Dict[str, List[Dict[str, Any]]]:
    """Recorded `free` sites grouped by the trailing field name of the freed lvalue."""
    releasers = _inv._c_releasers()
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for sites in (getattr(program, "c_invariant_sites", None) or {}).values():
        for s in sites:
            if s.get("kind") != "call" or (s.get("callee") or "") not in releasers:
                continue
            paths, bases = s.get("args_path") or [], s.get("args_base") or []
            if not paths:
                continue
            field = _inv._path_base_trailing(paths[0])[1]
            if field:
                groups[field].append({"pc": s.get("pc") or [],
                                      "args_path": [paths[0]],
                                      "args_base": [bases[0] if bases else ""]})
    return groups


def _candidate_id(field: str, atom: Atom) -> str:
    return f"free-{field}-only-when-{atom[0]}-{atom[1]}-{atom[2]}".replace("_", "-")


def _passes(stats: Dict[str, int], threshold: float, min_sites: int) -> bool:
    """The majority guard: enough sites, a strong majority follow the rule, and at least
    one does not (so the rule both holds widely and catches something)."""
    decided = stats["followers"] + stats["violations"]
    return (decided >= min_sites and stats["violations"] >= 1
            and stats["followers"] / decided >= threshold)


def proposal_evidence(program) -> List[Dict[str, Any]]:
    """A compact summary of the free sites a proposer can reason over: per freed field,
    how many frees there are and the sibling-comparison guards seen, most common first."""
    out = []
    for field, sites in sorted(_free_groups(program).items()):
        counts: Dict[Atom, int] = defaultdict(int)
        for s in sites:
            for atom in set(_guard_atoms(s["pc"], s["args_base"][0])):
                counts[atom] += 1
        out.append({"field": field, "frees": len(sites),
                    "guards": [{"var": a[0], "op": a[1], "value": a[2], "count": n}
                               for a, n in sorted(counts.items(), key=lambda kv: -kv[1])]})
    return out


def propose(program, proposer, *, threshold: float = 0.6, min_sites: int = 3
            ) -> List[Dict[str, Any]]:
    """Candidate `requires` invariants a model proposes, each held to the SAME majority
    guard as the structural miner. `proposer(evidence) -> [candidate dict, ...]` returns
    raw candidates (in the pack-entry shape); a candidate is validated through the pack
    schema (a malformed one is dropped) and kept only when `evaluate_candidate` shows a
    strong majority of its sites follow it and at least one does not -- so a hallucinated
    rule, which few real sites follow, is rejected by the evidence. Injectable, so the
    validation is tested with no model."""
    from frame.sil.packs.schema import _invariant_requires
    from frame.sil.packs import PackError
    kept: List[Dict[str, Any]] = []
    seen: set = set()
    for cand in (proposer(proposal_evidence(program)) or []):
        if not isinstance(cand, dict):
            continue
        # A free guarded by a sibling comparison is a tag rule: the unguarded frees are
        # the bug, so default it to `required` (as the structural miner does) unless the
        # proposal says otherwise.
        if (cand.get("operation") == "free" and isinstance(cand.get("when"), dict)
                and "var" in cand["when"] and "required" not in cand["when"]):
            cand = {**cand, "when": {**cand["when"], "required": True}}
        entry: Dict[str, Any] = {"id": str(cand.get("id") or ""), "kind": "requires"}
        try:
            _invariant_requires("model proposal", "candidate", cand, entry)
        except PackError:
            continue
        except Exception:
            continue
        stats = _inv.evaluate_candidate(program, entry)
        if not _passes(stats, threshold, min_sites):
            continue
        if not entry["id"] or entry["id"] in seen:
            entry["id"] = entry["id"] or f"proposed-{len(kept) + 1}"
        seen.add(entry["id"])
        entry["cwe"] = cand.get("cwe") if isinstance(cand.get("cwe"), str) and cand.get("cwe", "").startswith("CWE-") else "CWE-415"
        if isinstance(cand.get("description"), str) and cand["description"].strip():
            entry["description"] = cand["description"].strip()
        entry["_evidence"] = stats
        kept.append(entry)
    return kept


_LLM_SYSTEM = (
    "You review C/C++ memory code and propose data invariants of the form \"a field is freed "
    "only when a sibling value satisfies a comparison\" (a tag/union discriminant, a "
    "reference count, a length sign). You are given, per freed field, how many times it is "
    "freed and the sibling comparisons seen guarding those frees. Propose only rules the "
    "evidence supports; each will be re-checked against every site and dropped unless a strong "
    "majority already follow it, so a guessed rule is wasted. Reply with ONLY a JSON array of "
    "objects, each {\"id\", \"operation\": \"free\", \"subject\": \"<field>\", "
    "\"when\": {\"var\": \"<sibling field>\", \"op\": \"lt|le|gt|ge|eq|ne\", \"value\": <int>}, "
    "\"cwe\": \"CWE-415\", \"description\": \"<why>\"}. Empty array if nothing is well supported."
)


def _parse_candidate_array(text: str) -> List[Dict[str, Any]]:
    """The first JSON array of objects in the model's reply, else an empty list."""
    import json
    start = text.find("[")
    while start != -1:
        depth, i, instr, esc = 0, start, False, False
        while i < len(text):
            ch = text[i]
            if instr:
                esc = (ch == "\\" and not esc)
                if ch == '"' and not esc:
                    instr = False
            elif ch == '"':
                instr = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    try:
                        val = json.loads(text[start:i + 1])
                        return [c for c in val if isinstance(c, dict)] if isinstance(val, list) else []
                    except Exception:
                        break
            i += 1
        start = text.find("[", start + 1)
    return []


def llm_proposer(client):
    """A `propose` proposer backed by an LLM client: it sends the evidence summary and the
    system brief, and parses the model's JSON array of candidates. The majority guard in
    `propose` still decides what is kept, so a hallucinated rule is rejected by the code."""
    import json

    def _propose(evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not evidence:
            return []
        user = ("Freed fields and the sibling comparisons guarding their frees:\n"
                + json.dumps(evidence, indent=2)
                + "\n\nPropose the data invariants this evidence supports.")
        try:
            reply = client.detect_complete([{"role": "system", "content": _LLM_SYSTEM},
                                            {"role": "user", "content": user}])
        except Exception:
            return []
        return _parse_candidate_array(reply or "")

    return _propose


def _toml_str(s: str) -> str:
    return '"' + str(s).replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_pack_toml(language: str, candidates: List[Dict[str, Any]]) -> str:
    """The proposed candidates as a reviewable pack TOML. Keeps only the pack fields (the
    `_evidence` is dropped from the file but noted in each description), so the result
    loads through the normal pack schema."""
    lines = [
        "# Proposed C/C++ data invariants, learned from this codebase's own evidence.",
        "# Each rule is one a strong majority of a field's frees already follow; the",
        "# frees that break it are what a scan with this pack would flag. Review each",
        "# before use -- a rule is only as good as the evidence and the field's intent.",
        "",
        "[pack]",
        f"name = {_toml_str('learned-invariants')}",
        f"language = {_toml_str(language)}",
        "",
    ]
    for c in candidates:
        w = c["when"]
        lines += [
            "[[invariant]]",
            f"id = {_toml_str(c['id'])}",
            'kind = "requires"',
            'operation = "free"',
            f"subject = {_toml_str(c['subject'])}",
            (f"when = {{ var = {_toml_str(w['var'])}, op = {_toml_str(w['op'])}, "
             f"value = {int(w['value'])}, required = true }}"),
            f"cwe = {_toml_str(c.get('cwe') or 'CWE-415')}",
            f"description = {_toml_str(c.get('description') or '')}",
            "",
        ]
    return "\n".join(lines)


def mine(program, *, threshold: float = 0.6, min_sites: int = 3) -> List[Dict[str, Any]]:
    """Candidate tag (`operation = "free"`) invariants a program's evidence supports. For
    each freed field, the most common sibling-comparison guard across its frees is the
    candidate condition; the rule is kept only when at least `min_sites` frees exist, a
    fraction `threshold` of them follow the condition, and at least one does not (the rule
    both holds widely and has teeth). The minority are what the engine flags once the kept
    rule is applied with `required = true`."""
    out: List[Dict[str, Any]] = []
    for field, sites in sorted(_free_groups(program).items()):
        total = len(sites)
        if total < min_sites:
            continue
        counts: Dict[Atom, int] = defaultdict(int)
        for s in sites:
            for atom in set(_guard_atoms(s["pc"], s["args_base"][0])):
                counts[atom] += 1
        if not counts:
            continue
        atom = max(counts, key=lambda a: (counts[a], -abs(a[2])))   # most common, ties -> nearer 0
        when = {"var": atom[0], "op": atom[1], "value": atom[2], "required": True}
        followers = non = 0
        for s in sites:
            v = _inv._requires_verdict(program, s, when)
            if v is None:
                followers += 1
            elif v[0] == "refuted":
                non += 1
        decided = followers + non
        if decided < min_sites or non == 0 or followers / decided < threshold:
            continue
        out.append({
            "id": _candidate_id(field, atom),
            "kind": "requires", "operation": "free", "subject": field,
            "when": when, "cwe": "CWE-415",
            "description": (f"{field} is freed only when {atom[0]} {atom[1]} {atom[2]} "
                            f"({followers}/{decided} sites follow this)"),
            "_evidence": {"sites": total, "followers": followers, "violations": non},
        })
    return out
