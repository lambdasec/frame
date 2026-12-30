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

import re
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
                                      "args_base": [bases[0] if bases else ""],
                                      "line": s.get("line"), "kind": "call",
                                      "callee": s.get("callee"), "_key": s.get("_key")})
    return groups


def _slug(text: str) -> str:
    """A pack-safe id fragment: the pack schema requires an id of letters, digits, '.', '_'
    and '-' only, but a mined id is built from real field and variable names that can hold
    `->`, `[`, `*`, spaces and the like (`p->len`, `buf[i]`). Map every other character to
    '-', collapse runs, trim, and never return empty."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", str(text)).strip("-")
    return s or "x"


def _candidate_id(field: str, atom: Atom) -> str:
    return _slug(f"free-{field}-only-when-{atom[0]}-{atom[1]}-{atom[2]}")


def _index_bound_atoms(pc: List[Any], index_var: str, array_base: str) -> List[tuple]:
    """(op, bound-field) for each `<cmp>(Var(index_var), Var("array_base->field"))` in the
    path condition: the sibling field the element index is compared against, the shape the
    engine's read verdict grounds (`index < length`)."""
    from frame.core import ast as _ast
    out = []
    for f in pc:
        for atom in _flatten_and(f):
            op = _OP_NAME.get(type(atom).__name__)
            if op is None:
                continue
            left, right = getattr(atom, "left", None), getattr(atom, "right", None)
            if not (isinstance(left, _ast.Var) and isinstance(right, _ast.Var)):
                continue
            if str(left.name) != index_var:
                continue
            b, fld = _inv._path_base_trailing(str(right.name))
            if fld and (not array_base or b == array_base):
                out.append((op, fld))
    return out


def _holds_predicates(pc: List[Any], arg_base: str, arg_path: str) -> List[str]:
    """Predicate function names `P` for each `"P"(inner)` call-result guard in the path
    condition whose checked value is the call's own argument -- the type-check shape the
    engine's `holds` verdict grounds (`json_object_is_type(obj, ...)` before an accessor
    on `obj`)."""
    out = []
    for v in _inv._pc_vars(pc):
        m = _inv._HOLDS_VAR.match(str(v))
        if not m:
            continue
        inner = m.group("inner")
        if not arg_base or _inv._path_base_trailing(inner)[0] == arg_base or arg_base in inner \
                or (arg_path and arg_path in inner):
            out.append(m.group("fn"))
    return out


def _read_groups(program) -> Dict[str, List[Dict[str, Any]]]:
    """Recorded element-read sites grouped by the trailing field name of the read array."""
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for sites in (getattr(program, "c_invariant_sites", None) or {}).values():
        for s in sites:
            if s.get("kind") != "read":
                continue
            field = _inv._path_base_trailing(s.get("array_path") or "")[1]
            if field:
                groups[field].append(s)
    return groups


def _call_groups(program) -> Dict[str, List[Dict[str, Any]]]:
    """Recorded call sites that take an argument and are not releases (those are the tag
    domain), grouped by callee -- the candidates for a type-check-before-use rule."""
    releasers = _inv._c_releasers()
    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for sites in (getattr(program, "c_invariant_sites", None) or {}).values():
        for s in sites:
            callee = s.get("callee") or ""
            if s.get("kind") != "call" or not callee or callee in releasers:
                continue
            if not (s.get("args_path") or []):
                continue
            groups[callee].append(s)
    return groups


def _passes(stats: Dict[str, int], threshold: float, min_sites: int) -> bool:
    """Keep a rule when enough sites decide it and a strong majority follow it. Learning is
    decoupled from the target: a convention a strong majority already follow is a real rule
    even when the tree it is learned from has no counterexample (the violation it catches may
    be in the code scanned later), so a local violation is NOT required -- that coupling made
    a rule learnable only on a tree that already contained a bug, and silent on the clean
    twin only by learning nothing. The threshold is the abstain gate: when support is not a
    strong majority (valid variants the guard does not yet capture surface here as
    violations) the rule is not proposed, preferring no false alarms over catching more."""
    decided = stats["followers"] + stats["violations"]
    return decided >= min_sites and stats["followers"] / decided >= threshold


def proposal_evidence(program) -> Dict[str, List[Dict[str, Any]]]:
    """A compact summary of the sites a proposer can reason over, one section per minable
    form: per freed field the sibling-comparison guards seen, per read array the index
    bounds seen, per called function the predicate checks seen on its argument -- each
    most common first, so the model proposes rules the evidence already shows."""
    frees = []
    for field, sites in sorted(_free_groups(program).items()):
        counts: Dict[Atom, int] = defaultdict(int)
        for s in sites:
            for atom in set(_guard_atoms(s["pc"], s["args_base"][0])):
                counts[atom] += 1
        frees.append({"field": field, "frees": len(sites),
                      "guards": [{"var": a[0], "op": a[1], "value": a[2], "count": n}
                                 for a, n in sorted(counts.items(), key=lambda kv: -kv[1])]})
    reads = []
    for field, sites in sorted(_read_groups(program).items()):
        counts2: Dict[tuple, int] = defaultdict(int)
        for s in sites:
            iv = s.get("index_var")
            if iv is not None:
                for atom in set(_index_bound_atoms(s["pc"], str(iv), s.get("array_base") or "")):
                    counts2[atom] += 1
        reads.append({"array": field, "reads": len(sites),
                      "bounds": [{"op": a[0], "bound": a[1], "count": n}
                                 for a, n in sorted(counts2.items(), key=lambda kv: -kv[1])]})
    calls = []
    for callee, sites in sorted(_call_groups(program).items()):
        counts3: Dict[str, int] = defaultdict(int)
        for s in sites:
            base = (s.get("args_base") or [""])[0]
            path = (s.get("args_path") or [""])[0]
            for p in set(_holds_predicates(s["pc"], base, path)):
                if p != callee:
                    counts3[p] += 1
        calls.append({"callee": callee, "calls": len(sites),
                      "checks": [{"holds": p, "count": n}
                                 for p, n in sorted(counts3.items(), key=lambda kv: -kv[1])]})
    return {"frees": frees, "reads": reads, "calls": calls}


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
        entry: Dict[str, Any] = {"id": _slug(cand.get("id") or "") if cand.get("id") else "",
                                 "kind": "requires"}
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
    "You review C/C++ memory code and propose data invariants in three forms, each a rule a "
    "value's uses should obey:\n"
    "- a TAG rule: a field is freed only when a sibling value satisfies a comparison (a union "
    "discriminant, a reference count, a length sign) -- "
    "{\"operation\": \"free\", \"subject\": \"<field>\", "
    "\"when\": {\"var\": \"<sibling field>\", \"op\": \"lt|le|gt|ge|eq|ne\", \"value\": <int>}, \"cwe\": \"CWE-415\"}\n"
    "- an INITIALIZED-RANGE rule: an array is indexed only when the index is bounded against a "
    "sibling field -- {\"operation\": \"read\", \"subject\": \"<array field>\", "
    "\"when\": {\"op\": \"lt|le|gt|ge\", \"bound\": \"<sibling field>\"}, \"cwe\": \"CWE-125\"}\n"
    "- a TYPE-CHECK rule: an accessor is called only past a predicate check on its argument -- "
    "{\"operation\": \"call\", \"call\": [\"<callee>\"], "
    "\"when\": {\"holds\": \"<predicate function>\"}, \"cwe\": \"CWE-843\"}\n"
    "You are given, per freed field / read array / called function, how many sites there are and "
    "the guards, bounds and checks already seen. Propose only rules the evidence supports; each "
    "will be re-checked against every site and dropped unless a strong majority already follow "
    "it, so a guessed rule is wasted. Reply with ONLY a JSON array of such objects, each also "
    "with \"id\" and \"description\". Empty array if nothing is well supported."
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

    def _propose(evidence: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
        if not any((evidence or {}).get(k) for k in ("frees", "reads", "calls")):
            return []
        user = ("Freed fields, read arrays and called functions, with the guards, bounds and "
                "checks already seen at their sites:\n"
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
        "# Each rule is one a strong majority of an operation's sites already follow; the",
        "# sites that break it are what a scan with this pack would flag. Review each",
        "# before use -- a rule is only as good as the evidence and the field's intent.",
        "",
        "[pack]",
        f"name = {_toml_str('learned-invariants')}",
        f"language = {_toml_str(language)}",
        "",
    ]
    for c in candidates:
        w = c["when"]
        op = c.get("operation", "free")
        lines += ["[[invariant]]", f"id = {_toml_str(c['id'])}", 'kind = "requires"',
                  f"operation = {_toml_str(op)}"]
        if op == "call":
            lines.append(f"call = [{_toml_str(c['call'][0])}]")
            lines.append(f"when = {{ holds = {_toml_str(w['holds'])} }}")
        elif op == "read":
            lines.append(f"subject = {_toml_str(c['subject'])}")
            lines.append(f"when = {{ op = {_toml_str(w['op'])}, bound = {_toml_str(w['bound'])} }}")
        else:                                           # free (tag / reference-count)
            lines.append(f"subject = {_toml_str(c['subject'])}")
            lines.append(f"when = {{ var = {_toml_str(w['var'])}, op = {_toml_str(w['op'])}, "
                         f"value = {int(w['value'])}, required = true }}")
        lines += [f"cwe = {_toml_str(c.get('cwe') or 'CWE-672')}",
                  f"description = {_toml_str(c.get('description') or '')}", ""]
    return "\n".join(lines)


def _count_sites(program, sites: List[Dict[str, Any]], when: Dict[str, Any]) -> tuple:
    """(followers, violations) for a candidate `when`, decided by the real engine verdict.
    Counts SOURCE sites, not path visits: one operation recorded once per path condition is
    one site, so the visits of a source line are collapsed (a line a feasible path refutes
    is a violation even if other paths are safe: refuted dominates follower dominates
    undecided)."""
    order = {"undecided": 0, "follower": 1, "refuted": 2}
    groups: Dict[Any, str] = {}
    for s in sites:
        try:
            v = _inv._requires_verdict(program, s, when)
        except Exception:
            v = ("unknown", "", [])
        status = "follower" if v is None else ("refuted" if v[0] == "refuted" else "undecided")
        key = s.get("_key")
        key = key[:-1] if isinstance(key, tuple) else (
            s.get("line"), s.get("kind"), s.get("callee"), tuple(s.get("args_path") or []),
            s.get("array_path"), s.get("index_var"), s.get("index_const"))
        prev = groups.get(key)
        if prev is None or order[status] > order[prev]:
            groups[key] = status
    followers = sum(1 for st in groups.values() if st == "follower")
    non = sum(1 for st in groups.values() if st == "refuted")
    return followers, non


def _mine_tags(program, threshold: float, min_sites: int) -> List[Dict[str, Any]]:
    """Tag rules (`operation = "free"`): for each freed field, the most common sibling-
    comparison guard across its frees, kept under the majority guard and applied with
    `required = true` so the unguarded frees are flagged."""
    out: List[Dict[str, Any]] = []
    for field, sites in sorted(_free_groups(program).items()):
        if len(sites) < min_sites:
            continue
        counts: Dict[Atom, int] = defaultdict(int)
        for s in sites:
            for atom in set(_guard_atoms(s["pc"], s["args_base"][0])):
                counts[atom] += 1
        if not counts:
            continue
        atom = max(counts, key=lambda a: (counts[a], -abs(a[2])))   # most common, ties -> nearer 0
        when = {"var": atom[0], "op": atom[1], "value": atom[2], "required": True}
        followers, non = _count_sites(program, sites, when)
        if not _passes({"followers": followers, "violations": non}, threshold, min_sites):
            continue
        out.append({
            "id": _candidate_id(field, atom),
            "kind": "requires", "operation": "free", "subject": field,
            "when": when, "cwe": "CWE-415",
            "description": (f"{field} is freed only when {atom[0]} {atom[1]} {atom[2]} "
                            f"({followers}/{followers + non} sites follow this)"),
            "_evidence": {"sites": len(sites), "followers": followers, "violations": non},
        })
    return out


def _mine_reads(program, threshold: float, min_sites: int) -> List[Dict[str, Any]]:
    """Initialized-range rules (`operation = "read"`): for each read array, the most common
    bound its index is compared against a sibling field, kept under the majority guard so an
    unbounded read of that array is flagged."""
    out: List[Dict[str, Any]] = []
    for field, sites in sorted(_read_groups(program).items()):
        if len(sites) < min_sites:
            continue
        counts: Dict[tuple, int] = defaultdict(int)
        for s in sites:
            iv = s.get("index_var")
            if iv is None:
                continue
            for atom in set(_index_bound_atoms(s["pc"], str(iv), s.get("array_base") or "")):
                counts[atom] += 1
        if not counts:
            continue
        op, bound = max(counts, key=lambda a: counts[a])
        when = {"op": op, "bound": bound}
        followers, non = _count_sites(program, sites, when)
        if not _passes({"followers": followers, "violations": non}, threshold, min_sites):
            continue
        out.append({
            "id": _slug(f"read-{field}-only-when-index-{op}-{bound}"),
            "kind": "requires", "operation": "read", "subject": field,
            "when": when, "cwe": "CWE-125",
            "description": (f"{field} is indexed only when the index {op} {bound} "
                            f"({followers}/{followers + non} sites follow this)"),
            "_evidence": {"sites": len(sites), "followers": followers, "violations": non},
        })
    return out


def _mine_type_checks(program, threshold: float, min_sites: int) -> List[Dict[str, Any]]:
    """Type-check-before-use rules (`operation = "call"`, `when = {holds}`): for each
    callee taking an argument, the most common predicate checked on that argument before
    the call, kept under the majority guard so an unchecked call is flagged."""
    out: List[Dict[str, Any]] = []
    for callee, sites in sorted(_call_groups(program).items()):
        if len(sites) < min_sites:
            continue
        counts: Dict[str, int] = defaultdict(int)
        for s in sites:
            base = (s.get("args_base") or [""])[0]
            path = (s.get("args_path") or [""])[0]
            for p in set(_holds_predicates(s["pc"], base, path)):
                if p != callee:                       # a call is not its own type check
                    counts[p] += 1
        if not counts:
            continue
        holds = max(counts, key=lambda p: counts[p])
        when = {"holds": holds}
        followers, non = _count_sites(program, sites, when)
        if not _passes({"followers": followers, "violations": non}, threshold, min_sites):
            continue
        out.append({
            "id": _slug(f"call-{callee}-only-after-{holds}"),
            "kind": "requires", "operation": "call", "call": [callee],
            "when": when, "cwe": "CWE-843",
            "description": (f"{callee} is called only after {holds} "
                            f"({followers}/{followers + non} sites follow this)"),
            "_evidence": {"sites": len(sites), "followers": followers, "violations": non},
        })
    return out


def mine(program, *, threshold: float = 0.6, min_sites: int = 3) -> List[Dict[str, Any]]:
    """Candidate `requires` invariants a program's own evidence supports, across the three
    minable forms -- tag (`free`), initialized-range (`read`) and type-check-before-use
    (`call`). Each candidate's condition is the most common guard seen across the sites of
    that operation, and it is kept only when at least `min_sites` sites exist, a fraction
    `threshold` of them follow the condition, and at least one does not (the rule both
    holds widely and catches the minority that break it). The lifetime form is not mined:
    it is a sequence rule, not a per-site guard a majority can vouch for."""
    cands = (_mine_tags(program, threshold, min_sites)
             + _mine_reads(program, threshold, min_sites)
             + _mine_type_checks(program, threshold, min_sites))
    return [c for c in cands if _schema_valid(c)]


def _schema_valid(cand: Dict[str, Any]) -> bool:
    """True when a mined candidate passes the pack schema, so a learned pack always loads. A
    candidate the mining cannot express as a valid rule (a guard predicate that is not a plain
    call name, say) is dropped as a lead, exactly as a rejected model proposal is, rather than
    written into a pack that then fails to load and aborts the scan (seen on real libpng code)."""
    from frame.sil.packs.schema import _invariant_requires, PackError
    entry: Dict[str, Any] = {"id": _slug(cand.get("id") or "x"), "kind": "requires"}
    try:
        _invariant_requires("mined", "candidate", cand, entry)
        return True
    except PackError:
        return False
    except Exception:
        return False


def learn_from_tree(root: str, *, language: Optional[str] = None, file_limit: int = 5000,
                    threshold: float = 0.6, min_sites: int = 3, proposer=None
                    ) -> Tuple[int, Dict[str, List[Dict[str, Any]]]]:
    """Walk a C/C++ tree, record each file's invariant sites, and mine the candidate
    `requires` invariants its own evidence supports, per language. Returns
    ``(files_read, {language: [candidate, ...]})``. Shared by ``frame learn-invariants``
    and the change check, so both learn a codebase's conventions the same way. A
    ``proposer`` (from :func:`llm_proposer`) adds model proposals, each held to the same
    majority guard."""
    import os
    import types
    from frame.sil.scanner import FrameScanner, language_for_file
    from frame.sil.translator import SILTranslator

    skip_dirs = {"node_modules", "build", "dist", ".git", "vendor", "third_party"}
    files: List[str] = []
    if os.path.isfile(root):
        files = [root]
    else:
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = [d for d in dirs if not d.startswith(".") and d not in skip_dirs]
            for n in sorted(names):
                p = os.path.join(dirpath, n)
                if language_for_file(p) in ("c", "cpp"):
                    files.append(p)
            if len(files) >= file_limit:
                files = files[:file_limit]
                break

    by_lang: Dict[str, Dict[str, Any]] = {"c": {}, "cpp": {}}
    macros_by_lang: Dict[str, set] = {"c": set(), "cpp": set()}
    scanned = 0
    base = root if os.path.isdir(root) else os.path.dirname(root)
    for p in files:
        lang = language_for_file(p)
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                src = fh.read()
            prog = FrameScanner(language=lang)._get_frontend(lang).translate(src, p)
            tr = SILTranslator(prog)
            tr.record_c_invariant_facts = True
            tr.translate_program()
            rel = os.path.relpath(p, base)
            for proc, ss in (getattr(prog, "c_invariant_sites", None) or {}).items():
                by_lang[lang][f"{rel}:{proc}"] = ss
            macros_by_lang[lang] |= set(getattr(prog, "function_macros", None) or set())
            scanned += 1
        except Exception:
            continue

    proposals: Dict[str, List[Dict[str, Any]]] = {}
    for lang, merged in by_lang.items():
        if language and lang != language:
            continue
        if not merged:
            continue
        prog = types.SimpleNamespace(c_invariant_sites=merged,
                                     function_macros=macros_by_lang[lang])
        cands = mine(prog, threshold=threshold, min_sites=min_sites)
        if proposer is not None:
            have = {c["id"] for c in cands}
            for c in propose(prog, proposer, threshold=threshold, min_sites=min_sites):
                if c["id"] not in have:
                    cands.append(c)
        if cands:
            proposals[lang] = cands
    return scanned, proposals
