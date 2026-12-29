"""Invariants as data: a rule of the application, checked by the engine on every scan with no model.

A business-logic hunt learns what the application means to hold ("an order's quantity is at least
1", "an order is shipped only once it is paid") and proves it broken with an engine check. Saved
as a pack entry, the rule is checked again on every later scan, so what an agent learned once is
enforced in CI:

    [[invariant]]
    id = "order-quantity-positive"
    kind = "bound"              # a bound on a stored field
    field = "quantity"
    model = "Order"             # optional: only writes of this class's field
    min = 1                     # and/or max
    function = ["place"]        # optional: only in these functions

    [[invariant]]
    id = "ship-after-payment"
    kind = "guarded"            # a state a write requires
    field = "status"
    value = "shipped"           # optional: only writes of this literal
    guarded_by = "paid"         # a condition every path to the write passes (as `check guarded_by`)

A `guarded` entry may name `call` globs (call ids or names, `*.refund`) instead of a field.

Where a field is written (`sites`): an assignment to a path ending in the field (`order.quantity =
q`), a keyword / named argument of that name (`Order.objects.create(quantity=q)`), a setter
(`order.setQuantity(q)`, `set_quantity`), and a JS object literal holding only that key
(`Order.create({quantity: q})`; with several keys the lowering keeps no value per key). `model`
holds when the written object is of that class by evidence: a declared type, the class of
`self` / `this`, the call that produced it (`Order.objects.get(...)`), a call's own name or id.

The verdicts are the hunt's own checks (`logic_facts.check_bound`, `authz_guards.check_claim`):
refuted is a finding (a client-chosen value outside the bound, with the value that gets through;
a feasible path that reaches the write without the guard), unknown is a warning (the engine
cannot decide, so CI says so), proved is silent. Nothing here changes another finding."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

KINDS = ("bound", "guarded", "requires")
DEFAULT_CWE = {"bound": "CWE-1284", "guarded": "CWE-841", "requires": "CWE-672"}
# `bound` / `guarded` are value-fact checks for the OO languages; `requires` is a
# C / C++ data invariant checked over the path condition at a call (see `requires_results`).
LANGUAGES = ("python", "javascript", "typescript", "java", "csharp", "c", "cpp")
C_LANGUAGES = ("c", "cpp")
# A `requires` operation and the callees it matches ("free" -> the heap releasers).
_WHEN_OPS = {"lt": "Lt", "le": "Le", "gt": "Gt", "ge": "Ge", "eq": "Eq", "ne": "Neq"}


def _c_releasers() -> frozenset:
    try:
        from frame.sil import c_facts
        return frozenset(c_facts.releasers("heap")) | {"free"}
    except Exception:
        return frozenset({"free"})


def _path_base_trailing(name: str) -> Tuple[str, str]:
    """A path-condition variable's root object and trailing field: `s->len` and
    `s.len` both split to (`s`, `len`); a plain name to (name, name)."""
    parts = re.split(r"->|\.", str(name or ""))
    parts = [p for p in parts if p]
    if not parts:
        return "", ""
    return parts[0], parts[-1]


def _path_endswith(field_path: str, subject: str) -> bool:
    """Does the freed lvalue's field path end with the invariant's subject? `pdata`
    matches `s.pdata` and `x.c_string.pdata`; `c_string.pdata` matches only the latter."""
    fp = [p for p in re.split(r"->|\.", str(field_path or "")) if p]
    sub = [p for p in re.split(r"->|\.", str(subject or "")) if p]
    return bool(sub) and fp[-len(sub):] == sub


class Site(NamedTuple):
    line: int
    var: str            # the stored value as the engine names it ("" for a guarded call)
    what: str           # the write, for messages


class Result(NamedTuple):
    entry: Dict[str, Any]
    procedure: str
    line: int
    verdict: str        # refuted / unknown
    reason: str
    witness: List[Any]


def entries(program) -> List[Dict[str, Any]]:
    """The `[[invariant]]` entries of the packs applied to this program (a project's own)."""
    out: List[Dict[str, Any]] = []
    for pack in getattr(program, "active_packs", None) or []:
        out += list(getattr(pack, "invariants", None) or [])
    return out


def has_entries(packs: Iterable[Any], language: str) -> bool:
    def fam(x: str) -> str:
        return "javascript" if x in ("javascript", "typescript") else x
    return any(getattr(p, "invariants", None) and fam(getattr(p, "language", "") or "") == fam(language)
               for p in packs or [])


def _simple_type(text: str) -> str:
    t = str(text or "").split("<", 1)[0].strip().rstrip("?[]")
    return t.rsplit(".", 1)[-1]


def _segments(name: str) -> List[str]:
    return [s for s in re.split(r"[.:\s]+", str(name or "").replace("new ", "")) if s]


def _call_names(ins) -> List[str]:
    out = []
    func = str(getattr(ins, "func", "") or "").strip('"')
    if func:
        out.append(func)
    for attr in ("canonical",):
        v = getattr(ins, attr, None)
        if v:
            out.append(str(v))
    rt = getattr(ins, "receiver_type", None)
    if rt and str(rt) != "Unknown" and func:
        out.append(_simple_type(str(rt)) + "." + func.rsplit(".", 1)[-1])
    return out


def _receiver_head(ins) -> str:
    func = str(getattr(ins, "func", "") or "").strip('"')
    return func.rsplit(".", 1)[0] if "." in func else ""


def _head_types(program, proc, head: str, defs: Dict[str, list], calls: List[Any]) -> set:
    """What the object `head` is, by evidence: its declared type, the class of `self` / `this`,
    the type the frontend gave it as a call receiver, and the calls it was produced by."""
    out: set = set()
    for table in ("param_types", "var_types", "local_types"):
        t = (getattr(proc, table, None) or {}).get(head)
        if t:
            out.add(_simple_type(str(t)))
    if head in ("self", "this", "cls") and getattr(proc, "class_name", None):
        out.add(_simple_type(str(proc.class_name)))
    for c in calls:
        rt = getattr(c, "receiver_type", None)
        if rt and str(rt) != "Unknown" and _receiver_head(c) == head:
            out.add(_simple_type(str(rt)))
    name, hops = head, 0
    while name and hops < 4:
        hops += 1
        nxt = ""
        for d in defs.get(name) or []:
            if d[0] == "copy":
                nxt = str(d[1])
            elif d[0] == "call":
                out.update(_segments(d[1]))
        name = nxt
    return out


def _in_scope(proc, entry: Dict[str, Any]) -> bool:
    funcs = entry.get("function") or []
    if not funcs:
        return True
    name = str(getattr(proc, "name", "") or "")
    base = name.split("#")[0]
    simple = base.split("::")[-1].rsplit(".", 1)[-1]
    return any(f in (base, simple) or base.endswith("." + f) or base.endswith("::" + f) for f in funcs)


def _literal(exp) -> Optional[str]:
    from frame.sil.types import ExpConst
    if isinstance(exp, ExpConst):
        return str(getattr(exp, "value", "")).strip("'\"")
    return None


def _var_name(exp) -> str:
    from frame.sil.types import ExpFieldAccess, ExpVar
    if isinstance(exp, ExpVar):
        return str(exp.var)
    if isinstance(exp, ExpFieldAccess):
        return str(exp)
    return ""


def _setter_field(method: str) -> str:
    if method.startswith("set_") and len(method) > 4:
        return method[4:]
    if method.startswith("set") and len(method) > 3 and method[3].isupper():
        return method[3].lower() + method[4:]
    return ""


def sites(program, proc, entry: Dict[str, Any], defs: Optional[Dict[str, list]] = None) -> List[Site]:
    """The writes of `proc` the entry is about (see the module docstring)."""
    from frame.sil.instructions import Assign, Call
    defs = defs or {}
    field = entry.get("field") or ""
    model = entry.get("model") or ""
    want_value = entry.get("value")
    globs = entry.get("call") or []
    instrs = [ins for node in proc.nodes.values() for ins in node.instrs]
    calls = [ins for ins in instrs if isinstance(ins, Call)]
    out: List[Site] = []

    def model_ok(head: str = "", names: Iterable[str] = ()) -> bool:
        if not model:
            return True
        if any(model in _segments(n) for n in names):
            return True
        return bool(head) and model in _head_types(program, proc, head, defs, calls)

    def value_ok(exp) -> bool:
        return want_value is None or _literal(exp) == str(want_value)

    for ins in instrs:
        line = getattr(getattr(ins, "loc", None), "line", 0) or 0
        if not line:
            continue
        if field and isinstance(ins, Assign):
            target = str(ins.id)
            if "." in target and target.rsplit(".", 1)[1] == field:
                head = target.rsplit(".", 1)[0]
                if model_ok(head) and value_ok(ins.exp):
                    out.append(Site(line, target, f"{target} = {ins.exp}"))
            continue
        if not isinstance(ins, Call):
            continue
        names = _call_names(ins)
        args = [a for a, _ in (ins.args or [])]
        if globs:
            if any(fnmatchcase(n, g) for n in names for g in globs):
                out.append(Site(line, "", f"{names[0]}(...)"))
            continue
        if not field:
            continue
        kw = list(getattr(ins, "kwarg_names", None) or [])
        hit: Optional[Any] = None
        for i, k in enumerate(kw):
            if k == field and i < len(args):
                hit = args[i]
        method = names[0].rsplit(".", 1)[-1] if names else ""
        head = _receiver_head(ins)
        if hit is None and len(args) == 1 and _setter_field(method) == field:
            hit = args[0]
        if hit is None and len(args) == 1 and list(getattr(ins, "literal_keys", None) or []) == [f"0.{field}"]:
            hit = args[0]
            head = ""
        if hit is None:
            continue
        if not model_ok(head, names if not _setter_field(method) else ()) or not value_ok(hit):
            continue
        var = _var_name(hit)
        if var or want_value is not None:
            out.append(Site(line, var, f"{names[0]}({field}={hit})"))
    seen, uniq = set(), []
    for s in out:
        if (s.line, s.var) not in seen:
            seen.add((s.line, s.var))
            uniq.append(s)
    return uniq


def _decide(program, proc_name: str, entry: Dict[str, Any], site: Site) -> Optional[Result]:
    if entry["kind"] == "bound":
        from frame.sil.logic_facts import check_bound
        for op, key in (("lower_bound", "min"), ("upper_bound", "max")):
            if entry.get(key) is None:
                continue
            r = check_bound(program, proc_name, site.line, site.var, op, entry[key])
            if r.get("verdict") in ("refuted", "unknown"):
                return Result(entry, proc_name, site.line, r["verdict"], str(r.get("reason") or ""),
                              list(r.get("witness") or []))
        return None
    from frame.sil.authz_guards import check_claim
    r = check_claim(program, proc_name, site.line, {"kind": "guarded_by", "pattern": entry["guarded_by"]})
    if r.get("verdict") in ("refuted", "unknown"):
        return Result(entry, proc_name, site.line, r["verdict"], str(r.get("reason") or ""),
                      list(r.get("witness") or []))
    return None


def _when_formula(when: Dict[str, Any], var_name: str):
    """The `when` condition as a pure formula over `var_name`: `{op, value}` ->
    e.g. `Lt(Var(var_name), Const(value))`. None if the op or value is unusable."""
    from frame.core import ast as _ast
    op = _WHEN_OPS.get(str(when.get("op") or ""))
    value = when.get("value")
    if op is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    cls = getattr(_ast, op, None)
    if cls is None:
        return None
    return cls(_ast.Var(var_name), _ast.Const(value))


_HOLDS_VAR = re.compile(r'^"(?P<fn>[^"]+)"\((?P<inner>.*)\)$')


def _pc_vars(pc: List[Any]) -> set:
    out: set = set()
    for f in pc:
        try:
            out |= set(f.free_vars())
        except Exception:
            pass
    return out


def _index_text(site: Dict[str, Any]) -> str:
    iv = site.get("index_var")
    if iv is not None:
        return str(iv)
    ic = site.get("index_const")
    return str(ic) if ic is not None else "?"


def _ground_field(pc_vars: set, base_hint: str, trailing: str) -> Optional[str]:
    """A path variable whose trailing field name is `trailing`, preferring the one under
    object `base_hint` (`s->len` for base `s`). None if no such variable is on the path."""
    for v in pc_vars:
        b, t = _path_base_trailing(v)
        if t == trailing and (not base_hint or b == base_hint or not b):
            return v
    for v in pc_vars:                         # same trailing name under any object
        if _path_base_trailing(v)[1] == trailing:
            return v
    return None


def _ground_all(pc_vars: set, base_hint: str, trailing: str) -> List[str]:
    """Every path variable whose trailing field name is `trailing`, those under object
    `base_hint` first. The same field reached directly (`s->len`) and through a local copy
    (`curlen` with `curlen == s->len` on the path) both trail `len`, so a guard proved
    under ANY of them means the operation is guarded. Preferring no false alarms over
    catching more, the site is a follower if the rule holds under any grounding."""
    pref, rest = [], []
    for v in pc_vars:
        b, t = _path_base_trailing(v)
        if t != trailing:
            continue
        (pref if (not base_hint or b == base_hint or not b) else rest).append(v)
    return pref + rest


def _solve_requires(pc: List[Any], wf, witness_var: Optional[str], reason: str, subject: str
            ) -> Optional[Tuple[str, str, List[Any]]]:
    """safe (None) when the path entails `wf`; refuted (with a model witness) when a
    feasible path falsifies it; undecided on a solver error."""
    from frame.core.ast import And, Not
    try:
        from frame.checking.checker import EntailmentChecker
        checker = EntailmentChecker()
        # `And` is a binary node, so conjoin the path condition by folding, never by
        # splatting a list into one constructor call (that raised TypeError on any path
        # with two or more facts, i.e. almost every guarded path, and silently turned the
        # site into an "unknown").
        violating = Not(wf)
        for f in reversed(list(pc)):
            violating = And(f, violating)
        if not checker.is_satisfiable(violating):
            return None
        value = None
        if witness_var:
            try:
                model = checker.satisfying_model(violating)
                if isinstance(model, dict):
                    value = model.get(witness_var)
            except Exception:
                value = None
    except Exception as exc:
        return ("unknown", f"engine could not decide: {type(exc).__name__}", [])
    witness = [{"from": subject, "value": witness_var, "equals": value}] if value is not None \
        else [{"from": subject}]
    return ("refuted", reason, witness)


def _requires_verdict(program, site: Dict[str, Any], when: Dict[str, Any]
                      ) -> Optional[Tuple[str, str, List[Any]]]:
    """Decide one `requires` site against the recorded path condition. The operation is
    safe when the path entails `when`, refuted when a feasible path reaches it with
    `when` falsifiable. For a comparison against a constant (`{var, op, value}`) a path
    that does not even mention the guard variable is undecided (a warning); a missing
    type check (`{holds = ...}`) is itself refuted. For a read bound (`{op, bound}`) a
    non-constant index with no proof of the bound is refuted, a constant index with the
    bound absent is undecided. The abstract names are grounded to path variables under
    the same object as the operation's value (`s->len`, `s->length`, `"is_string"(x)`)."""
    from frame.core.ast import Neq, Lt, Le, Gt, Ge, Eq, Var, Const
    pc = site.get("pc") or []
    pc_vars = _pc_vars(pc)

    if site.get("kind") == "read":            # operation = "read", when = {op, bound}
        base_hint = site.get("array_base") or ""
        subject = f"{site.get('array_path')}[{_index_text(site)}]"
        iv, ic = site.get("index_var"), site.get("index_const")
        if iv is not None:
            lhs = Var(str(iv))
        elif ic is not None:
            lhs = Const(ic)
        else:
            return ("unknown", "the element index is not a simple expression", [])
        bound = str(when.get("bound") or "")
        cls = {"lt": Lt, "le": Le, "gt": Gt, "ge": Ge, "eq": Eq, "ne": Neq}.get(str(when.get("op")))
        if cls is None:
            return None
        candidates = _ground_all(pc_vars, base_hint, bound)
        if not candidates:
            if ic is not None:
                return ("unknown", f"the path does not constrain {bound!r}", [])
            candidates = [f"{base_hint}->{bound}" if base_hint else bound]
        # Safe if the bound holds under ANY grounding of the length field (direct or a
        # copy); refuted only when every grounding is falsifiable (see the free branch).
        refuted: Optional[Tuple[str, str, List[Any]]] = None
        for rhs_name in candidates:
            r = _solve_requires(pc, cls(lhs, Var(rhs_name)), str(iv) if iv is not None else None,
                       f"a read reaches {subject} without {_index_text(site)} {when.get('op')} {bound}", subject)
            if r is None:
                return None
            if refuted is None or r[0] == "refuted":
                refuted = r
        return refuted

    subject = (site.get("args_path") or [""])[0]
    base_hint = (site.get("args_base") or [""])[0]

    if "holds" in when:                       # operation = "call", when = {holds}
        holds = str(when.get("holds") or "")
        grounded = None
        for v in pc_vars:
            m = _HOLDS_VAR.match(str(v))
            if not m or m.group("fn") != holds:
                continue
            inner = m.group("inner")
            if not base_hint or _path_base_trailing(inner)[0] == base_hint or base_hint in inner:
                grounded = v
                break
        if grounded is None:
            # A function-like macro predicate (`json_is_string(j)`) is expanded before it
            # reaches the path condition, so its name is gone and only the expansion
            # (`j->type == STRING`) is on the path. We cannot match the name, but we can
            # tell the check is present from the expansion: the clean guard constrains the
            # predicate's argument, the injected bug constrains nothing. So when `holds`
            # names a known function-like macro, a path that constrains the argument object
            # is treated as checked; one that does not is still refuted.
            macros = getattr(program, "function_macros", None) or set()
            if holds in macros and base_hint:
                for v in pc_vars:
                    if _path_base_trailing(str(v))[0] == base_hint:
                        return None
            return ("refuted", f"the operation runs without checking {holds}({subject})",
                    [{"from": subject}])
        return _solve_requires(pc, Neq(Var(grounded), Const(0)), None,
                       f"a path reaches the operation without {holds}({subject})", subject)

    want = str(when.get("var") or "")         # operation = "free", when = {var, op, value}
    candidates = _ground_all(pc_vars, base_hint, want)
    if not candidates:
        if not when.get("required"):
            return ("unknown", f"the path does not constrain {want!r}", [])
        candidates = [f"{base_hint}->{want}" if base_hint else want]  # free var: the check is simply missing
    # Safe if the guard holds under ANY grounding of the field (the field itself, or a
    # local copy of it); refuted only when every grounding is falsifiable on a feasible
    # path. An equality that relates a copy to the field can only make a guard provable,
    # so this never invents a violation.
    refuted: Optional[Tuple[str, str, List[Any]]] = None
    for grounded in candidates:
        wf = _when_formula(when, grounded)
        if wf is None:
            return None
        r = _solve_requires(pc, wf, grounded,
                       f"a path reaches the operation without {grounded} {when.get('op')} {when.get('value')}",
                       subject)
        if r is None:
            return None                       # proved under this grounding -> follower
        if refuted is None or r[0] == "refuted":
            refuted = r
    return refuted


def lifetime_specs(table: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The `operation = "lifetime"` invariants as specs the translator tracks during the
    walk: the establish call(s) with the holder/referent argument positions, and the
    free call(s) with the referent position. Already validated by the pack schema."""
    out: List[Dict[str, Any]] = []
    for e in table:
        if e.get("kind") != "requires" or e.get("operation") != "lifetime":
            continue
        est, fr = e.get("establish") or {}, e.get("free") or {}
        out.append({
            "id": e["id"], "cwe": e.get("cwe"),
            "establish": {"calls": set(est.get("calls") or []),
                          "holder": int(est.get("holder", -1)), "referent": int(est.get("referent", -1))},
            "free": {"calls": set(fr.get("calls") or []), "referent": int(fr.get("referent", -1))},
        })
    return out


def requires_results(program, table: List[Dict[str, Any]]) -> Tuple[List[Result], set]:
    """The `requires` (C/C++) invariants against the call sites recorded for this
    program (`program.c_invariant_sites`). A refuted or undecided site is a result."""
    sites_by_proc = getattr(program, "c_invariant_sites", None) or {}
    releasers = _c_releasers()
    procs = getattr(program, "procedures", None) or {}
    out: List[Result] = []
    met: set = set()
    for entry in table:
        if entry.get("kind") != "requires":
            continue
        op = entry.get("operation")
        subject = entry.get("subject") or ""
        globs = entry.get("call") or []
        when = entry.get("when") or {}
        if op == "lifetime":
            # The walk already decided these path-sensitively; emit the recorded
            # violations (a use of a holder after its referent was freed).
            for proc_name, recorded in sites_by_proc.items():
                proc = procs.get(proc_name)
                if proc is not None and not _in_scope(proc, entry):
                    continue
                for s in recorded:
                    if s.get("invariant_id") != entry["id"]:
                        continue
                    if s.get("kind") in ("lifetime_seen", "lifetime_violation"):
                        met.add(entry["id"])
                    if s.get("kind") == "lifetime_violation":
                        h, r = s.get("holder"), s.get("referent")
                        out.append(Result(entry, proc_name, s["line"], "refuted",
                                          f"{h} is used after {r} is freed (a use-after-free through the reference)",
                                          [{"holder": h, "referent": r}]))
            continue
        for proc_name, recorded in sites_by_proc.items():
            proc = procs.get(proc_name)
            if proc is not None and not _in_scope(proc, entry):
                continue
            for s in recorded:
                what = _requires_site_label(op, subject, globs, releasers, s)
                if what is None:
                    continue
                met.add(entry["id"])
                try:
                    v = _requires_verdict(program, s, when)
                except Exception as exc:
                    v = ("unknown", f"engine could not decide: {type(exc).__name__}", [])
                if v is not None:
                    out.append(Result(entry, proc_name, s["line"], v[0], f"{what}: {v[1]}", v[2]))
    return out, met


def _requires_site_label(op: str, subject: str, globs: List[str], releasers: set,
                         s: Dict[str, Any]) -> Optional[str]:
    """A label for a recorded site this `requires` operation matches, else None. The one
    place the free / call / read site matching lives, shared by `requires_results` and the
    miner's candidate evaluation."""
    if op == "read":
        if s.get("kind") != "read" or not _path_endswith(s.get("array_path") or "", subject):
            return None
        return f"{s.get('array_path')}[{_index_text(s)}]"
    if s.get("kind") != "call":
        return None
    callee = s.get("callee") or ""
    paths = s.get("args_path") or []
    if op == "free":
        if callee not in releasers or not paths or not _path_endswith(paths[0], subject):
            return None
        return f"free({paths[0]})"
    if not any(fnmatchcase(callee, g) or callee.rsplit(".", 1)[-1] == g for g in globs):   # op == "call"
        return None
    return f"{callee}({paths[0] if paths else ''})"


def evaluate_candidate(program, entry: Dict[str, Any]) -> Dict[str, int]:
    """How a candidate `requires` entry fares across the program's recorded sites:
    `followers` (the engine proves the condition), `violations` (a feasible path breaks
    it), `undecided`, and `total`. The majority guard reads this: keep a rule only when a
    strong majority follow it and at least one does not."""
    op = entry.get("operation")
    subject = entry.get("subject") or ""
    globs = entry.get("call") or []
    when = entry.get("when") or {}
    releasers = _c_releasers()
    # One operation in the source is visited on many paths and recorded once per path
    # condition; count SOURCE sites, not path visits (a `free` line reached 14 ways is one
    # site, not 14). Group by source identity -- the recorded `_key` without its path-id
    # tail -- and collapse the visits: a site a feasible path refutes is a violation even
    # if other paths are safe (`refuted` dominates `follower` dominates `undecided`).
    order = {"undecided": 0, "follower": 1, "refuted": 2}
    groups: Dict[Any, str] = {}
    for recorded in (getattr(program, "c_invariant_sites", None) or {}).values():
        for s in recorded:
            if _requires_site_label(op, subject, globs, releasers, s) is None:
                continue
            try:
                v = _requires_verdict(program, s, when)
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
    violations = sum(1 for st in groups.values() if st == "refuted")
    undecided = sum(1 for st in groups.values() if st == "undecided")
    return {"followers": followers, "violations": violations,
            "undecided": undecided, "total": followers + violations + undecided}


def check_program(program, table: Optional[List[Dict[str, Any]]] = None
                  ) -> Tuple[List[Result], set]:
    """Every invariant against every write it is about in `program`: the refuted and undecided
    results, and the ids of the entries that met a write (an entry that meets none is stale)."""
    table = entries(program) if table is None else table
    if not table:
        return [], set()
    # `requires` (C/C++) invariants run over the recorded call sites, not the writes.
    requires_table = [e for e in table if e.get("kind") == "requires"]
    out: List[Result] = []
    met: set = set()
    if requires_table:
        r_out, r_met = requires_results(program, requires_table)
        out += r_out
        met |= r_met
    vf = getattr(program, "value_facts", None) or {}
    for proc in list((getattr(program, "procedures", None) or {}).values()):
        rec = vf.get(proc.name) or {}
        for entry in table:
            if entry.get("kind") == "requires" or not _in_scope(proc, entry):
                continue
            try:
                found = sites(program, proc, entry, rec.get("defs") or {})
            except Exception:
                continue
            for site in found:
                met.add(entry["id"])
                if entry["kind"] == "bound" and not site.var:
                    continue
                try:
                    r = _decide(program, proc.name, entry, site)
                except Exception as exc:
                    r = Result(entry, proc.name, site.line, "unknown",
                               f"engine could not decide: {type(exc).__name__}", [])
                if r is not None:
                    out.append(r._replace(reason=f"{site.what}: {r.reason}"))
    return out, met


def describe(r: Result) -> str:
    e = r.entry
    if e["kind"] == "requires":
        when = e.get("when") or {}
        op = e.get("operation")
        if op == "lifetime":
            est, fr = e.get("establish") or {}, e.get("free") or {}
            return (f"invariant {e['id']} (a holder from {', '.join(est.get('calls') or [])} "
                    f"must not be used after {', '.join(fr.get('calls') or [])} frees its referent)"
                    + (f": {e['description']}" if e.get("description") else "")
                    + f". {'Broken' if r.verdict == 'refuted' else 'Undecided'} in {r.procedure}: {r.reason}")
        what = {"free": f"free({e.get('subject')})",
                "read": f"{e.get('subject')}[index]"}.get(op, f"{', '.join(e.get('call') or [])}(...)")
        sym = {"lt": "<", "le": "<=", "gt": ">", "ge": ">=", "eq": "==", "ne": "!="}.get(str(when.get("op")), when.get("op"))
        if "holds" in when:
            cond = f"{when.get('holds')}(...) was checked"
        elif "bound" in when:
            cond = f"index {sym} {when.get('bound')}"
        else:
            cond = f"{when.get('var')} {sym} {when.get('value')}"
        rule = f"{what} only when {cond}"
    elif e["kind"] == "bound":
        rule = " and ".join(x for x in (
            f"{e.get('model') + '.' if e.get('model') else ''}{e['field']} >= {e['min']}" if e.get("min") is not None else "",
            f"{e.get('model') + '.' if e.get('model') else ''}{e['field']} <= {e['max']}" if e.get("max") is not None else "") if x)
    else:
        what = e.get("field") or ", ".join(e.get("call") or [])
        rule = f"{what} is written only past a check matching {e['guarded_by']!r}"
    lead = f"invariant {e['id']} ({rule})"
    if e.get("description"):
        lead += f": {e['description']}"
    return f"{lead}. {'Broken' if r.verdict == 'refuted' else 'Undecided'} in {r.procedure}: {r.reason}"


# ---- learning from a hunt ----------------------------------------------------------------

def learn(program, proc_name: str, check: Dict[str, Any], finding: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The invariant a hunt finding's refuted engine check states, as an entry, when the check
    names a write the entry can find again: a bound on the field the checked value is stored in,
    or a guard on that write. Scoped to the function the agent checked (a rule it established
    there; drop `function` to hold it everywhere). None when the checked line is not such a write."""
    from frame.sil.hunt_units import simple_name
    kind = str(check.get("kind") or "")
    try:
        line = int(check.get("line") or 0)
    except (TypeError, ValueError):
        return None
    proc = (getattr(program, "procedures", None) or {}).get(proc_name)
    if proc is None or not line:
        return None
    defs = ((getattr(program, "value_facts", None) or {}).get(proc_name) or {}).get("defs") or {}
    probe = {"id": "", "kind": "bound", "field": "", "function": []}
    candidates: List[Tuple[str, Site]] = []
    from frame.sil.instructions import Assign, Call
    for node in proc.nodes.values():
        for ins in node.instrs:
            ln = getattr(getattr(ins, "loc", None), "line", 0) or 0
            if ln not in (line, line + 1, line - 1):
                continue
            fields: List[str] = []
            if isinstance(ins, Assign) and "." in str(ins.id):
                fields.append(str(ins.id).rsplit(".", 1)[1])
            elif isinstance(ins, Call):
                fields += [k for k in (getattr(ins, "kwarg_names", None) or []) if k]
                names = _call_names(ins)
                sf = _setter_field(names[0].rsplit(".", 1)[-1]) if names else ""
                if sf:
                    fields.append(sf)
                keys = list(getattr(ins, "literal_keys", None) or [])
                if len(keys) == 1 and keys[0].startswith("0.") and keys[0].count(".") == 1:
                    fields.append(keys[0][2:])
            for f in fields:
                for s in sites(program, proc, {**probe, "field": f}, defs):
                    if s.line == ln:
                        candidates.append((f, s))
    if kind in ("lower_bound", "upper_bound"):
        var = str(check.get("var") or "")
        chosen = None
        for f, s in candidates:
            if s.line == line and (not var or s.var == var or s.var.endswith("." + var)
                                   or _stores(defs, s.var, var)):
                chosen = (f, s)
                break
        if chosen is None:
            return None
        try:
            bound = float(check.get("bound"))
            bound = int(bound) if bound == int(bound) else bound
        except (TypeError, ValueError):
            return None
        entry = {"id": "", "kind": "bound", "field": chosen[0],
                 ("min" if kind == "lower_bound" else "max"): bound}
    elif kind == "guarded_by" and check.get("pattern"):
        chosen = next(((f, s) for f, s in candidates if s.line == line), None)
        if chosen is None:
            return None
        entry = {"id": "", "kind": "guarded", "field": chosen[0], "guarded_by": str(check["pattern"])}
    else:
        return None
    entry["function"] = [simple_name(proc_name)]
    mech = str(finding.get("mechanism") or "")
    entry["cwe"] = str(finding.get("cwe") or "") or DEFAULT_CWE[entry["kind"]]
    entry["description"] = str(finding.get("invariant") or "")[:300]
    base = re.sub(r"[^a-z0-9]+", "-", f"{simple_name(proc_name)}-{entry['field']}-{mech or entry['kind']}".lower()).strip("-")
    entry["id"] = base or "invariant"
    return entry


def _stores(defs: Dict[str, list], target: str, var: str) -> bool:
    """`target` holds `var` through copies (`order.quantity = qty`)."""
    name, hops = target, 0
    while name and hops < 6:
        hops += 1
        nxt = ""
        for d in defs.get(name) or []:
            if d[0] == "copy":
                nxt = str(d[1])
        if nxt == var:
            return True
        name = nxt
    return False


def to_toml(rows: List[Dict[str, Any]], language: str) -> str:
    """A pack holding the entries, for `.frame/packs/` (`--save-invariants`)."""
    def val(v: Any) -> str:
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return repr(v)
        if isinstance(v, list):
            return "[" + ", ".join(val(x) for x in v) + "]"
        s = str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")
        return f'"{s}"'
    fam = "javascript" if language in ("javascript", "typescript") else language
    lines = ["[pack]", 'name = "invariants"', f'language = "{fam}"',
             'description = "Invariants a hunt proved broken, checked by the engine on every scan"', ""]
    order = ("id", "kind", "model", "field", "value", "call", "min", "max", "guarded_by", "function",
             "cwe", "severity", "description", "references")
    for e in rows:
        lines.append("[[invariant]]")
        for k in order:
            if e.get(k) not in (None, "", []):
                lines.append(f"{k} = {val(e[k])}")
        lines.append("")
    return "\n".join(lines)


__all__ = ["DEFAULT_CWE", "KINDS", "LANGUAGES", "Result", "Site", "check_program", "describe", "entries",
           "has_entries", "learn", "sites", "to_toml"]
