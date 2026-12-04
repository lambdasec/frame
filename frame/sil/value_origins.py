"""Value origins: the call a variable's value comes from, so a later call on it has a callee id.

`const c = mysql.createConnection(o); c.query(q)` makes `c.query` the call
`mysql.createConnection.query`, as Python's frontend already names `conn.execute` after
`conn = sqlite3.connect(...)`. A name counts only when it is bound exactly once in its procedure
(never a parameter), or once at module level and never in the procedure that reads it; a copy
`d = c` carries the origin. Nothing is guessed: a name bound twice, or to anything but a call
with an id, has no origin, and its calls keep `canonical = None`.

What those calls return is data (`specs/data/value-types.toml`, `typed_names`): `sqlite3.connect`
returns a `sqlite3.Connection`, whose `cursor()` returns a `sqlite3.Cursor`, so
`sqlite3.connect.cursor.execute` is looked up as `sqlite3.Cursor.execute` and under the spec
table's receiver names for that type (`cursor.execute`)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

try:                                        # Python 3.11+
    import tomllib
except ModuleNotFoundError:                 # pragma: no cover - 3.10
    import tomli as tomllib                 # type: ignore[no-redef]

from .instructions import Assign, Call
from .types import ExpCall, ExpConst, ExpVar

MODULE = "<module>"
PATH = Path(__file__).parent / "specs" / "data" / "value-types.toml"


def _call_text(call: Call) -> Optional[str]:
    """The callee as a dotted name; an optional call (`m?.get()`) calls the same method."""
    f = call.func
    if isinstance(f, ExpConst) and isinstance(f.value, str):
        return f.value.replace("?.", ".")
    if isinstance(f, ExpVar):
        return str(f.var).replace("?.", ".")
    parts = []
    while type(f).__name__ == "ExpFieldAccess":         # `db.collection(...)` written in an expression
        parts.insert(0, f.field_name)
        f = f.base
    if parts and isinstance(f, ExpVar):
        return ".".join([str(f.var)] + parts)
    return None


def _dotted(exp) -> Optional[str]:
    """`g.db` for a variable or an attribute path on one (`ExpFieldAccess` chains), else None."""
    parts = []
    while type(exp).__name__ == "ExpFieldAccess":
        parts.insert(0, exp.field_name)
        exp = exp.base
    return ".".join([str(exp.var)] + parts) if isinstance(exp, ExpVar) else None


def _ret_name(call: Call) -> Optional[str]:
    ret = call.ret
    if not ret:
        return None
    ident = ret[0] if isinstance(ret, tuple) else ret
    return str(ident)                                  # `$app_1`: a temporary, not the variable app


def _instrs(proc):
    for node in proc.nodes.values():
        yield from node.instrs


def _required_module(call: Call, proc) -> Optional[str]:
    """`require("express")`: the value is the module itself (CommonJS), named by its specifier."""
    if _call_text(call) != "require" or len(call.args) != 1:
        return None
    arg = call.args[0][0] if isinstance(call.args[0], tuple) else call.args[0]
    if isinstance(arg, ExpConst) and isinstance(arg.value, str) and arg.value \
            and not arg.value.startswith((".", "/")):        # a project file: link_modules gives what it exports
        return arg.value
    return None


def _module_qualified(text: Optional[str], modules: Set[str]) -> Optional[str]:
    """A call the frontend already names after an imported module (`@hapi/hapi.server` for
    `Hapi.server(...)` with `Hapi = require("@hapi/hapi")`): that name is what it is."""
    if not text:
        return None
    for m in modules:
        if text == m or text.startswith(m + "."):
            return text
    return None


def _returned_origins(proc, scope: Dict[str, str], module_scope: Dict[str, str],
                      imports: Optional[Dict[str, str]] = None,
                      returning: Optional[Dict[str, str]] = None) -> Set[Optional[str]]:
    """The origins of what `proc` returns: a variable or an attribute path (`return g.db`), as
    the procedure binds it, else as the module does when the procedure does not bind it; or a
    call written in the return (`return new Sequelize(...)`), through the file's imports."""
    defs = _definitions(proc)
    out: Set[Optional[str]] = set()
    for i in _instrs(proc):
        if type(i).__name__ != "Return":
            continue
        value = getattr(i, "value", None)
        if isinstance(value, ExpCall):
            out.add(_expression_call_origin(
                value, imports or {}, returning,
                lambda n: scope.get(n) or (module_scope.get(n) if n not in defs else None)))
            continue
        key = _dotted(value)
        if key is None:
            continue                               # a constant (`return None`) holds no object
        out.add(scope.get(key) or (module_scope.get(key) if key not in defs else None))
    return out


def _global_paths(program, scopes: Dict[str, Dict[str, str]], imports: Dict[str, str]) -> Dict[str, str]:
    """Attribute paths on an imported or module-level object (`g.db` with `from flask import g`)
    that every write in the file binds to the same kind of value: the path holds it in every
    function (`@app.before_request` stores `g.db`, a handler calls `g.db.execute`). A write
    whose value is unknown, two writes that disagree, or a `setattr` on the object with a
    computed name give the path no origin."""
    module = program.procedures.get(MODULE)
    module_defs = _definitions(module) if module is not None else {}
    dynamic = set(getattr(program, "dynamic_attr_heads", None) or ())
    seen: Dict[str, Set[Optional[str]]] = {}
    for name, proc in program.procedures.items():
        defs = _definitions(proc)
        params = {str(p) for p, _ in proc.params}
        for key in defs:
            head, dot, _ = key.partition(".")
            if not dot or head in dynamic or head in params or (name != MODULE and head in defs):
                continue
            if head not in imports and head not in module_defs:
                continue                           # a local's attribute, not a shared object's
            seen.setdefault(key, set()).add(scopes.get(name, {}).get(key))
    return {k: next(iter(v)) for k, v in seen.items() if len(v) == 1 and None not in v}


def _definitions(proc) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for p, _ in proc.params:
        counts[str(p)] = 2        # a parameter is never single-bound
    for i in _instrs(proc):
        name = _ret_name(i) if isinstance(i, Call) else str(i.id) \
            if isinstance(i, Assign) else None
        if name:
            counts[name] = counts.get(name, 0) + 1
    return counts


def _expression_call_origin(exp, imports: Dict[str, str], returning: Optional[Dict[str, str]] = None,
                            origin_of=None) -> Optional[str]:
    """`new Pool(o)` / `mysql.createPool(o)` written as an expression (no Call instruction): the
    class or the call id, through the file's imports; a call of a function whose returns are one
    value (`returning`) is that value."""
    if not isinstance(exp, ExpCall):
        return None
    text = _call_text(exp)
    if not text:
        return None
    if returning and text in returning:
        return returning[text]
    new = text.startswith("new ")
    name = text[4:] if new else text
    head, _, rest = name.partition(".")
    qualified = imports.get(head)
    if qualified is None and origin_of is not None and head.isidentifier():
        qualified = origin_of(head)                 # `new sqlite3.Database(f)`, sqlite3 a value
    if qualified is None or not head.isidentifier():
        return None
    return f"{qualified}.{rest}" if rest else qualified


def _origins(proc, outer: Dict[str, str], fill: bool, imports: Optional[Dict[str, str]] = None,
             params: Optional[Dict[str, str]] = None, python: bool = False,
             returning: Optional[Dict[str, str]] = None,
             extra: Optional[Dict[str, List[Optional[str]]]] = None,
             classes: Optional[Set[str]] = None) -> Dict[str, str]:
    """Origins of the names bound once in `proc`; with `fill`, also give unresolved calls on
    them their callee id. `params`: origins of parameters every caller agrees on (a project's
    `require("./routes")(app)` with `app = express()`), else a parameter has none. `classes`:
    Python names that are classes; calling one whose origin is known builds an instance of that
    origin (`TokenSerializer(...)` with TokenSerializer a kind of `ModelSerializer`)."""
    imports = imports or {}
    imported_modules = {v for v in imports.values() if v}
    defs = _definitions(proc)
    origin: Dict[str, str] = dict(params or {})
    through = passes("python") if python else {}
    receivers_ = {p.split(".", 1)[0] for p in origin if "." in p}          # `self` of `self.conn`
    receivers_ |= {p.split(".", 1)[0] for p in outer if "." in p and p.split(".", 1)[0] not in defs}
    if True:                                            # a parameter (or a TS local) declared as a library type
        declared = dict(getattr(proc, "local_types", None) or {}) if not python else {}
        declared.update(getattr(proc, "param_types", None) or {})
        for name, text in declared.items():
            head, _, rest = text.partition(".")
            if name in origin or not head.isidentifier():
                continue
            # a class whose value the module knows (`Coupon`, a project model whose base is
            # Django's `Model`, linked from the file that defines it) types the parameter as an
            # instance of that, rather than by its import path
            known = outer.get(head) if python and head not in defs else None
            if known:
                origin[name] = f"{known}.{rest}" if rest else known
            elif head in imports:
                origin[name] = f"{imports[head]}.{rest}" if rest else imports[head]
    modules: Set[str] = set()          # names holding a module itself (`require("express")`), not a call's result
    params_ = {str(p) for p, _ in proc.params}
    bound: Dict[str, Dict[int, Optional[str]]] = {}     # a name bound several times: each binding's origin
    for name, values in (extra or {}).items():          # bindings nested functions make (`win = ...`)
        if name in defs and name not in params_:
            defs[name] = defs.get(name, 0) + len(values)
            bound[name] = {-(k + 1): v for k, v in enumerate(values)}

    def note(name: str, instr, value: Optional[str]) -> None:
        if defs.get(name, 0) > 1 and name not in params_:
            # `let db;` (lowered `db = null`) holds no object: a call on db runs on another binding
            exp = getattr(instr, "exp", None)
            empty = isinstance(exp, ExpConst) and exp.value is None
            bound.setdefault(name, {})[id(instr)] = "" if empty else value

    def of(name: str) -> Optional[str]:
        if name in origin:
            return origin[name]
        return outer.get(name) if name not in defs else None

    for _ in range(8):                                  # chains `a = f(); b = a.g(); b.h()`
        changed = False
        for i in _instrs(proc):
            if isinstance(i, Call):
                text = _call_text(i)
                receiver_given = text and text.split(".", 1)[0] in (params or {})   # an entry point's `receiver`
                if fill and python and text and "." in text and i.canonical is not None:
                    head, rest = text.split(".", 1)        # an imported name whose project value is known
                    known = of(head)
                    if known and head in imports and known != imports[head] \
                            and i.canonical == f"{imports[head]}.{rest}":
                        i.canonical = None
                parts_ = text.split(".") if text else []
                field_head = ".".join(parts_[:2]) if len(parts_) > 2 and parts_[0] in receivers_ else None
                held = (origin.get(field_head) or (outer.get(field_head) if parts_[0] not in defs else None)) \
                    if field_head else None
                if fill and python and held and i.canonical is not None and parts_[0] in imports \
                        and i.canonical == ".".join([imports[parts_[0]]] + parts_[1:]):
                    i.canonical = None            # `g.db.execute()`: the value the file stored on flask.g
                if fill and python and text and "." in text and i.canonical is not None \
                        and i.canonical == getattr(i, "canonical_by_inference", None):
                    known_ = of(text.split(".", 1)[0])
                    if known_ is not None and not i.canonical.startswith(known_ + "."):
                        i.canonical = None        # the project proves the receiver's type: it wins
                        i.canonical_by_inference = None
                if i.canonical is None and fill and text and held:
                    _set(i, f"{held}.{'.'.join(parts_[2:])}")   # `self.conn.cursor()`, `models.sequelize.query()`
                    changed = True
                elif i.canonical is None and fill and text and "." in text \
                        and (receiver_given or not text.startswith(("this.", "self."))):
                    head, rest = text.split(".", 1)
                    o = of(head)
                    if o is not None and head.replace("$", "_").isidentifier():
                        _set(i, f"{o}.{rest}")
                        changed = True
                elif i.canonical is None and fill and text and text in modules:
                    _set(i, origin[text])                 # `require("express")()`: calling the module value
                    changed = True
                elif i.canonical is None and fill and not python and text and "." not in text \
                        and text.replace("$", "_").isidentifier() and of(text) is not None:
                    _set(i, f"{of(text)}()")              # calling a value: `knex("users")`, `pgp(cn)`
                    changed = True
                r = _ret_name(i)
                required = _required_module(i, proc)
                produced = i.canonical or required or _module_qualified(text, imported_modules)
                if produced and produced.endswith(".<init>"):   # Java / C# `new X(...)`: an X
                    produced = produced[:-len(".<init>")]
                if text and returning and text in returning:                # a function returning one value
                    produced = returning[text]
                if python and classes and text in classes and of(text) is not None:
                    produced = of(text)                   # an instance of the class's library base
                if python and produced and produced in through and i.args:  # `contextlib.closing(x)` is x
                    arg = i.args[through[produced]][0] if through[produced] < len(i.args) else None
                    produced = (of(str(arg.var)) if isinstance(arg, ExpVar) else
                                _expression_call_origin(arg, imports, returning) if arg is not None else None)
                if r and defs.get(r) == 1 and produced and origin.get(r) != produced:
                    origin[r] = produced
                    changed = True
                if r:
                    note(r, i, produced)
                if r and required and defs.get(r) == 1:
                    modules.add(r)
            elif isinstance(i, Assign) and not python and type(i.exp).__name__ == "ExpFieldAccess":
                # a member of a module: `MongoClient = require("mongodb").MongoClient`, `Pool = pg.Pool`
                x, base = str(i.id), i.exp.base
                head = None
                if isinstance(base, ExpCall) and _call_text(base) == "require" and len(base.args) == 1 \
                        and isinstance(base.args[0], ExpConst) and isinstance(base.args[0].value, str) \
                        and not base.args[0].value.startswith((".", "/")):
                    head = base.args[0].value
                elif isinstance(base, ExpVar) and str(base.var) in modules:
                    head = origin.get(str(base.var))
                o = f"{head}.{i.exp.field_name}" if head else None
                if o is None and isinstance(base, ExpVar):  # a field whose value is known (`db = $arg2.db`)
                    o = of(f"{base.var}.{i.exp.field_name}")
                if o and defs.get(x) == 1 and origin.get(x) != o:
                    origin[x] = o
                    changed = True
                note(x, i, o)
            elif isinstance(i, Assign) and python and type(i.exp).__name__ == "ExpFieldAccess":
                # `conn = self.conn`, `db = getattr(g, "_database", None)`: what the path holds
                x, path = str(i.id), _dotted(i.exp)
                o = of(path) if path else None
                if o and defs.get(x) == 1 and origin.get(x) != o:
                    origin[x] = o
                    changed = True
                note(x, i, o)
            elif isinstance(i, Assign) and not isinstance(i.exp, (ExpVar, ExpCall)):
                note(str(i.id), i, None)                   # a literal: no origin (null: no object yet)
            elif isinstance(i, Assign) and isinstance(i.exp, (ExpVar, ExpCall)):
                x = str(i.id)
                o = of(str(i.exp.var)) if isinstance(i.exp, ExpVar) else _expression_call_origin(i.exp, imports, returning, of)
                if o is not None and defs.get(x) == 1 and origin.get(x) != o:
                    origin[x] = o
                    changed = True
                note(x, i, o)
                if isinstance(i.exp, ExpVar) and str(i.exp.var) in modules and defs.get(x) == 1:
                    modules.add(x)
        for name, values in bound.items():              # every binding gives the same kind of value
            agreed = set(values.values()) - {""}
            if len(values) == defs.get(name) and len(agreed) == 1 and None not in agreed \
                    and origin.get(name) != next(iter(agreed)):
                origin[name] = next(iter(agreed))
                changed = True
        if not changed:
            break
    if fill and python:
        _fill_by_latest_binding(proc, origin, imports, returning)
    return origin


def _set(call, canonical: str) -> None:
    """A callee id value origins gave: recomputed whenever the origins are (`_reset_filled`)."""
    call.canonical = canonical
    call.canonical_by_origin = canonical


def _reset_filled(program) -> None:
    """Before origins are recomputed: the ids they gave go, so better-known origins (a project's
    imports learned late) rename the calls. A call whose id changes loses the pack spec matched on
    the old one (`packs.apply.reapply_rules` matches it again)."""
    for proc in program.procedures.values():
        for i in _instrs(proc):
            given = getattr(i, "canonical_by_origin", None)
            if given is not None and i.canonical == given:
                i.canonical = None
                i.canonical_by_origin = None
                i.stale_pack_spec = getattr(i, "pack_spec", None) is not None


def _settle_filled(program) -> bool:
    """After: drop the pack spec of a call whose id moved. Returns whether any id moved."""
    moved = False
    for proc in program.procedures.values():
        for i in _instrs(proc):
            changed = getattr(i, "canonical_by_origin", None) != getattr(i, "_prev_origin_id", None)
            if getattr(i, "stale_pack_spec", None) is not None:
                if i.stale_pack_spec and changed:
                    i.pack_spec = None
                i.stale_pack_spec = None
            if changed and isinstance(i, Call):
                moved = True                       # a new or different id: the packs' rules may meet it
    return moved


def _fill_by_latest_binding(proc, origin: Dict[str, str], imports: Dict[str, str],
                            returning: Optional[Dict[str, str]]) -> None:
    """A name bound more than once (`RESPONSE = ""` ... `RESPONSE = make_response(RESPONSE)`):
    a call on it takes the origin of the binding that reaches it, when that is the latest one
    in the same block (straight-line code, no path between them rebinding it)."""
    defs = _definitions(proc)
    through = passes("python")
    for node in proc.nodes.values():
        latest: Dict[str, Optional[str]] = {}
        for i in node.instrs:
            if isinstance(i, Call):
                text = _call_text(i)
                if i.canonical is None and text and "." in text:
                    head, rest = text.split(".", 1)
                    if defs.get(head, 0) > 1 and latest.get(head):
                        _set(i, f"{latest[head]}.{rest}")
                r = _ret_name(i)
                if r:
                    produced = i.canonical or (returning or {}).get(text or "")
                    if produced in through:                 # `closing(x)` is x
                        idx = through[produced]
                        arg = i.args[idx][0] if idx < len(i.args) else None
                        produced = (latest.get(str(arg.var)) or origin.get(str(arg.var))) \
                            if isinstance(arg, ExpVar) else None
                    latest[r] = produced
            elif type(i).__name__ == "Assign":
                x = str(i.id)
                if isinstance(i.exp, ExpVar):
                    v = str(i.exp.var)
                    latest[x] = latest.get(v) or origin.get(v)
                elif isinstance(i.exp, ExpCall):
                    latest[x] = _expression_call_origin(i.exp, imports, returning)
                else:
                    latest[x] = None


def _module_params(program, param_origins, imports: Dict[str, str]) -> Dict[str, str]:
    """Module-level origins given from outside (a project's imported names), and, in Python, each
    class of the file whose base has an origin (`class Order(db.Model)` with `db = SQLAlchemy()`,
    `class Order(models.Model)`): the class is a kind of that base (its class attributes, such as a
    model's `query` or `objects`, are the base's)."""
    out = dict(param_origins.get(MODULE) or {})
    if (getattr(program, "language", "") or "") != "python":
        return out
    module = program.procedures.get(MODULE)
    module_origins: Dict[str, str] = {}
    if module is not None:
        module_origins = _origins(module, {}, fill=False, imports=imports, params=dict(out))
    for name, info in (getattr(program, "class_info", None) or {}).items():
        if name in out:
            continue
        for base in getattr(info, "bases", ()) or ():
            head, _, rest = base.partition(".")
            o = module_origins.get(head) or out.get(head) or imports.get(head)
            if o and head.isidentifier():
                out[name] = f"{o}.{rest}" if rest else o
                break
    return out


def annotate(program, param_origins: Optional[Dict[str, Dict[str, str]]] = None) -> None:
    """Fill `Call.canonical` from value origins (calls whose callee id the frontend left unset),
    and record each procedure's origins (`Program.value_origins`: procedure -> name -> origin,
    a nested function seeing its enclosing functions' names). Idempotent; run again with
    `param_origins` (procedure -> parameter -> origin) once callers are known."""
    imports = {k: str(v) for k, v in (getattr(program, "imports", None) or {}).items()}
    # TypeScript type aliases naming a library type, this file's and the ones it imports
    # (`link_modules`): a parameter declared with one is typed like the library type
    for name, typed in {**_local_type_aliases(program, imports),
                        **(getattr(program, "type_imports", None) or {})}.items():
        imports[name] = typed
    python = (getattr(program, "language", "") or "") == "python"
    if python:
        for proc in program.procedures.values():
            for i in _instrs(proc):
                if isinstance(i, Call):
                    i._prev_origin_id = getattr(i, "canonical_by_origin", None)
    param_origins = param_origins or getattr(program, "param_origins", None) or {}
    program.param_origins = param_origins
    returning: Dict[str, str] = dict(getattr(program, "call_origins", None) or {})
    for _ in range(3):                          # a function returning what another returns
        scopes = _annotate_scopes(program, param_origins, imports, python, returning)
        fields = _init_field_origins(program, scopes, python)
        merged = {k: dict(v) for k, v in param_origins.items()}
        for name, extra in fields.items():
            merged.setdefault(name, {}).update({k: v for k, v in extra.items() if k not in merged.get(name, {})})
        if not python:              # a TS field declared with a type holds one (after what the constructor sets)
            for name, extra in _declared_field_origins(program, imports).items():
                merged.setdefault(name, {}).update({k: v for k, v in extra.items() if k not in merged.get(name, {})})
        if merged != param_origins:
            param_origins = merged
            program.param_origins = merged
            scopes = _annotate_scopes(program, param_origins, imports, python, returning)
        found = dict(returning)
        for name, proc in program.procedures.items():
            if name == MODULE or proc.is_method or "#" in name:
                continue
            values = _returned_origins(proc, scopes.get(name, {}), scopes.get(MODULE, {}),
                                       imports, returning)
            if len(values) == 1 and None not in values:
                found[name] = next(iter(values))
        if found == returning:
            break
        returning = found
    program.return_origins = {k: v for k, v in returning.items() if k in program.procedures}
    program.value_origins = scopes
    if python:
        program.origins_moved = _settle_filled(program) or getattr(program, "origins_moved", False)
    program.export_origin = scopes.get(MODULE, {}).get("module.exports")
    program.export_fields = _export_fields(program, scopes.get(MODULE, {}))


def _local_type_aliases(program, imports: Dict[str, str]) -> Dict[str, str]:
    """This file's TypeScript aliases of a library type (`type DB = MySql2Database<S>`), as the
    library type's id (`drizzle-orm/mysql2.MySql2Database`). An alias of a relative import or of
    another alias names nothing here (an imported alias is `link_modules`' business)."""
    out: Dict[str, str] = {}
    for alias, written in (getattr(program, "type_aliases", None) or {}).items():
        head, _, rest = written.partition(".")
        module = imports.get(head)
        if module and not module.startswith(".") and alias not in imports:
            out[alias] = f"{module}.{rest}" if rest else module
    return out


def _export_fields(program, module_scope: Dict[str, str]) -> Dict[str, str]:
    """JS: the fields of the object a module exports that hold a value with an origin
    (`db.sequelize = sequelize; module.exports = db`, `exports.pool = new Pool()`)."""
    heads = {"module.exports", "exports"}
    module = program.procedures.get(MODULE)
    for i in (_instrs(module) if module is not None else ()):
        if type(i).__name__ == "Assign" and str(i.id) == "module.exports" and isinstance(i.exp, ExpVar):
            heads.add(str(i.exp.var))
    out: Dict[str, str] = {}
    for key, o in module_scope.items():
        head, _, field = key.rpartition(".")
        if head in heads and field.isidentifier():
            out.setdefault(field, o)
    return out


def _init_field_origins(program, scopes, python: bool = True) -> Dict[str, Dict[str, str]]:
    """A field a class's constructor sets from a value with an origin (`self.conn = conn` in a
    Python `__init__`, `this.db = db` in a JS/TS `constructor` or a TS parameter property; conn
    handed a connection by every caller) has it in the class's other methods, under their own
    receiver's name (`self.conn`, `this.db`)."""
    out: Dict[str, Dict[str, str]] = {}
    for init in program.procedures.values():
        if not init.is_method or not init.class_name \
                or init.simple_name not in (("__init__",) if python else ("constructor", "<fields>")) \
                or (python and not init.params):
            continue
        receiver = init.params[0][0].name if python else "this"
        found: Dict[str, str] = {}
        for i in _instrs(init):
            target = str(i.id) if type(i).__name__ == "Assign" else ""
            if target.startswith(receiver + ".") and target.count(".") == 1 and isinstance(i.exp, ExpVar):
                o = scopes.get(init.name, {}).get(str(i.exp.var))
                if o:
                    found[target[len(receiver) + 1:]] = o
        if not found:
            continue
        for proc in program.procedures.values():
            if proc is init or not proc.is_method or proc.class_name != init.class_name \
                    or getattr(proc, "is_static", False) or (python and not proc.params):
                continue
            recv = proc.params[0][0].name if python else "this"
            out[proc.name] = {f"{recv}.{f}": o for f, o in found.items()}
    return out


def _declared_field_origins(program, imports: Dict[str, str]) -> Dict[str, Dict[str, str]]:
    """TypeScript: a field declared with an imported type (`protected repo_:
    ModulesSdkTypes.IMedusaInternalService<T>`) holds a value of that type in the class's instance
    methods (`this.repo_`), whatever the constructor assigns it (an injected container's
    destructured argument names no type of its own)."""
    out: Dict[str, Dict[str, str]] = {}
    for cls, info in (getattr(program, "class_info", None) or {}).items():
        typed: Dict[str, str] = {}
        for field_name, written in (getattr(info, "field_types", None) or {}).items():
            head, _, rest = str(written).partition(".")
            if head in imports and head.isidentifier():
                typed[field_name] = f"{imports[head]}.{rest}" if rest else imports[head]
        if not typed:
            continue
        for proc in program.procedures.values():
            if proc.is_method and proc.class_name == cls and not getattr(proc, "is_static", False):
                out[proc.name] = {f"this.{f}": o for f, o in typed.items()}
    return out


def _outer_bindings(program, imports, returning) -> Dict[str, Dict[str, List[Optional[str]]]]:
    """JS: what nested functions assign to variables of an enclosing scope (`let win;` ...
    `win = new BrowserWindow()` in a callback): declaring procedure -> name -> each value's origin
    (None when unknown; null counts as no object)."""
    out: Dict[str, Dict[str, List[Optional[str]]]] = {}
    for proc in program.procedures.values():
        writes = set(getattr(proc, "outer_writes", None) or ())
        if not writes:
            continue
        owner_of: Dict[str, str] = {}
        for name in writes:                               # the nearest enclosing procedure binding it
            cur = getattr(proc, "parent", None)
            while cur and cur in program.procedures and name not in _definitions(program.procedures[cur]):
                cur = getattr(program.procedures[cur], "parent", None)
            owner_of[name] = cur if cur in program.procedures else MODULE
        for i in _instrs(proc):
            if type(i).__name__ != "Assign" or str(i.id) not in writes:
                continue
            exp = i.exp
            if isinstance(exp, ExpConst) and exp.value is None:
                value: Optional[str] = ""
            elif isinstance(exp, ExpCall):
                value = _expression_call_origin(exp, imports, returning)
            else:
                value = None
            if isinstance(exp, ExpVar):                   # `win = $win_3`: the call bound before it
                for j in _instrs(proc):
                    if isinstance(j, Call) and _ret_name(j) == str(exp.var):
                        value = j.canonical
                declared = (getattr(proc, "param_types", None) or {}).get(str(exp.var))
                if value is None and declared:            # `db = seq` with `seq: Sequelize`
                    head, _, rest = declared.partition(".")
                    if head.isidentifier() and head in imports:
                        value = f"{imports[head]}.{rest}" if rest else imports[head]
            out.setdefault(owner_of[str(i.id)], {}).setdefault(str(i.id), []).append(value)
    return out


def _annotate_scopes(program, param_origins, imports, python, returning) -> Dict[str, Dict[str, str]]:
    """Every procedure's origins. Python attribute paths on a shared object (`g.db`) whose writes
    all agree (`_global_paths`) are visible to every procedure, as the module's names are; a
    path found that way can type another write (`g.cur = g.db.cursor()`), so it repeats."""
    paths: Dict[str, str] = {}
    for _ in range(3):
        scopes = _annotate_scopes_once(program, param_origins, imports, python, returning, paths)
        found = _global_paths(program, scopes, imports) if python else {}
        if found == paths:
            break
        paths = found
    return scopes


def _origin_classes(program) -> Set[str]:
    """Python names that are classes in this file: its own, and those it imports from project
    files (`link_python_modules` records them, through re-exports)."""
    return set(getattr(program, "class_info", None) or {}) | set(getattr(program, "imported_classes", None) or ())


def _annotate_scopes_once(program, param_origins, imports, python, returning,
                          paths: Dict[str, str]) -> Dict[str, Dict[str, str]]:
    if python:
        _reset_filled(program)
    module = program.procedures.get(MODULE)
    scopes: Dict[str, Dict[str, str]] = {}
    extra = {} if python else _outer_bindings(program, imports, returning)
    globals_ = {} if python else {
        name: value for name, value in (getattr(program, "global_origins", None) or {}).items()
        if name not in imports and (module is None or name not in _definitions(module))}
    classes = _origin_classes(program) if python else None
    outer = _origins(module, dict(globals_), fill=True, imports=imports,
                     params=_module_params(program, param_origins, imports),
                     python=python, returning=returning, extra=extra.get(MODULE),
                     classes=classes) \
        if module is not None else _module_params(program, param_origins, imports)
    outer = {**paths, **globals_, **outer}
    scopes[MODULE] = outer

    def visible(name: str, seen: Set[str]) -> Dict[str, str]:
        """What a procedure sees from outside: the module's names and its enclosing functions'
        (their `this.` fields only in an arrow function, whose `this` is theirs)."""
        proc = program.procedures.get(name)
        parent = getattr(proc, "parent", None) if proc is not None else None
        if not parent or parent not in program.procedures or parent in seen:
            return dict(outer)
        out = visible(parent, seen | {name})
        if parent not in scopes:
            scopes[parent] = _origins(program.procedures[parent], out, fill=True, imports=imports,
                                      params=param_origins.get(parent), python=python, returning=returning,
                                      extra=extra.get(parent), classes=classes)
        out.update(scopes[parent])
        if not python and not getattr(proc, "lexical_this", False):
            out = {k: v for k, v in out.items() if not k.startswith("this.")}
        return out

    for name, proc in program.procedures.items():
        if name != MODULE and name not in scopes:
            scopes[name] = _origins(proc, visible(name, set()), fill=True, imports=imports, python=python,
                                    params=param_origins.get(name), returning=returning, extra=extra.get(name),
                                    classes=classes)
    return scopes


def origin_in_scope(program, proc_name: str, name: str, imports: bool = True) -> Optional[str]:
    """The origin of `name` as procedure `proc_name` sees it (its own binding, an enclosing
    function's, the module's), else the file's import of that name."""
    scopes = getattr(program, "value_origins", None) or {}
    seen: Set[str] = set()
    cur: Optional[str] = proc_name
    while cur and cur not in seen:
        seen.add(cur)
        found = scopes.get(cur, {}).get(name)
        if found is not None:
            return found
        proc = program.procedures.get(cur)
        if proc is not None and cur != MODULE and name in _definitions(proc):
            return None                                   # bound here, without an origin
        cur = getattr(proc, "parent", None) if proc is not None else None
        if not cur and proc_name != MODULE and MODULE not in seen:
            cur = MODULE
    if not imports:
        return None
    imported = (getattr(program, "imports", None) or {}).get(name)
    return str(imported) if imported is not None else None


def call_sites(proc):
    """(callee text, argument expressions) of every call `proc` makes: its Call instructions and
    the calls written inside expressions (`const repo = new Repo(pool)`, which the JS frontend
    lowers as an Assign of the call expression; `res.json(find(db.collection("a")))`)."""
    def nested(exp):
        if isinstance(exp, ExpCall):
            yield _call_text(exp) or "", list(exp.args)
        for child in _sub_exps(exp):
            yield from nested(child)
    for i in _instrs(proc):
        if isinstance(i, Call):
            yield _call_text(i) or "", [a for a, _ in i.args]
            for a, _ in i.args:
                yield from nested(a)
        else:
            exp = getattr(i, "exp", None) if type(i).__name__ == "Assign" else \
                getattr(i, "value", None) if type(i).__name__ == "Return" else None
            if exp is not None:
                yield from nested(exp)


def _sub_exps(exp):
    """The expressions directly inside `exp`."""
    if isinstance(exp, ExpCall):
        return list(exp.args)
    out = []
    for name in ("base", "left", "right", "operand", "index", "condition", "true_exp", "false_exp"):
        child = getattr(exp, name, None)
        if child is not None and hasattr(child, "free_vars"):
            out.append(child)
    for name in ("parts",):
        out += [c for c in (getattr(exp, name, None) or ()) if hasattr(c, "free_vars")]
    return out


def constructed_class(text: str) -> Optional[str]:
    """`new Repo` -> `Repo` (a JS/TS constructor call), else None."""
    return text[4:] if text.startswith("new ") and text[4:].isidentifier() else None


def same_file_parameter_origins(program) -> Dict[str, Dict[str, str]]:
    """Within one file: a function's parameter that every call of it (by its plain name) passes a
    value of the same origin (a handler handing its response to `send(res, x)`; `new Repo(pool)`
    for the class's constructor): procedure -> parameter -> origin. A parameter some call passes
    something else has none."""
    seen: Dict[Tuple[str, int], Set[Optional[str]]] = {}
    imports = {k: str(v) for k, v in (getattr(program, "imports", None) or {}).items()}
    returning = getattr(program, "return_origins", None) or {}
    for proc in program.procedures.values():
        for text, args in call_sites(proc):
            if not args:
                continue
            cls = constructed_class(text)
            callee = program.procedures.get(f"{cls}.constructor" if cls else text) or \
                (program.procedures.get(cls) if cls else None)          # a constructor function
            if callee is None or (callee is proc and not cls):
                continue
            if callee is proc:                          # `return new UserDAO(db)` inside UserDAO
                args = [a if not (isinstance(a, ExpVar) and n < len(proc.params)
                                  and str(a.var) == str(proc.params[n][0])) else None for n, a in enumerate(args)]
            for n, arg in enumerate(args):
                if arg is None:
                    continue
                origin = origin_in_scope(program, proc.name, str(arg.var)) if isinstance(arg, ExpVar) else \
                    _expression_call_origin(arg, imports, returning,
                                            lambda name, p=proc.name: origin_in_scope(program, p, name, imports=False))
                seen.setdefault((callee.name, n), set()).add(origin)
    out: Dict[str, Dict[str, str]] = {}
    for (name, n), origins in seen.items():
        proc = program.procedures[name]
        if len(origins) == 1 and None not in origins and n < len(proc.params):
            out.setdefault(name, {})[proc.params[n][0].name] = next(iter(origins))
    return out


def link_python_modules(programs: Dict[str, object], bindings) -> None:
    """In a project: a name a Python file imports from another project file (`from app import
    app`) has the origin that file's module level binds it to (`app = Flask(__name__)`), through
    re-exports. `bindings(key)` gives a file's local name -> (file, symbol) imports."""
    for _ in range(4):                                  # a name re-exported by an `__init__`
        changed = False
        for key, program in programs.items():
            if (getattr(program, "language", "") or "") != "python":
                continue
            found: Dict[str, str] = {}
            calls: Dict[str, str] = {}
            imported_classes: Set[str] = set()
            for local, (file, symbol) in bindings(key).items():
                target = programs.get(file)
                if target is not None and local not in program.procedures and (
                        symbol in (getattr(target, "class_info", None) or {})
                        or symbol in (getattr(target, "imported_classes", None) or ())):
                    imported_classes.add(local)
                scopes = getattr(target, "value_origins", None) or {} if target is not None else {}
                origin = scopes.get(MODULE, {}).get(symbol)
                if origin and local not in program.procedures:
                    found[local] = origin
                returned = (getattr(target, "return_origins", None) or {}).get(symbol) if target is not None else None
                if returned and local not in program.procedures:
                    calls[local] = returned          # an imported function returning one value
            if imported_classes - set(getattr(program, "imported_classes", None) or ()):
                program.imported_classes = set(getattr(program, "imported_classes", None) or ()) | imported_classes
                changed = True
            if calls != (getattr(program, "call_origins", None) or {}):
                program.call_origins = calls
                annotate(program, getattr(program, "param_origins", None) or {})
                changed = True
            current = getattr(program, "param_origins", None) or {}
            merged = {k: dict(v) for k, v in current.items()}
            module = merged.setdefault(MODULE, {})
            new = {k: v for k, v in found.items() if module.get(k) != v}
            if new:
                module.update(new)
                annotate(program, merged)
                changed = True
        if not changed:
            break


def link_modules(programs: Dict[str, object], resolve) -> None:
    """In a project: a call on a module another file of the project is (`../db.query`, the JS
    frontend's name for `db.query` after `const db = require("../db")`) takes the origin of the
    value that file exports (`module.exports = mysql.createPool(...)`). `resolve(key, specifier)`
    gives the file a specifier names, or None."""
    for key, program in programs.items():
        # the local name bound to such a module has that value at module scope, so a call written
        # inside an expression (`res.json(await db.query(q))`, no Call instruction) is typed too
        scopes = getattr(program, "value_origins", None)
        bound: Dict[str, str] = {}                    # local name -> the value it is bound to
        module = scopes.setdefault(MODULE, {}) if scopes is not None else {}
        types: Dict[str, str] = {}                    # imported type aliases of a library type
        for name, spec in (getattr(program, "imports", None) or {}).items():
            spec = str(spec)
            if not spec.startswith("."):
                # a tsconfig `paths` alias (`@/lib/db`) the project resolves to one of its files
                head = spec.rpartition(".")[0] or spec
                if not (head and (resolve(key, head) or resolve(key, spec))):
                    continue
            mod, _, symbol = spec.rpartition(".")
            alias_file = resolve(key, mod) if mod and symbol else None
            aliased = programs.get(alias_file) if alias_file else None
            if aliased is not None and symbol in (getattr(aliased, "type_aliases", None) or {}):
                held = _local_type_aliases(aliased, {k: str(v) for k, v in
                                                     (getattr(aliased, "imports", None) or {}).items()})
                if symbol in held:
                    types[name] = held[symbol]
            target = resolve(key, spec)
            origin = getattr(programs.get(target), "export_origin", None) if target else None
            if target is None and "." in spec.lstrip("."):   # `const { pool } = require("./db")`
                mod, _, field = spec.rpartition(".")
                target = resolve(key, mod)
                origin = (getattr(programs.get(target), "export_fields", None) or {}).get(field) if target else None
            if origin:
                bound[name] = origin
                if module.get(name) != origin:
                    module.setdefault(name, origin)
                    program.origins_moved = True
            for field, held in ((getattr(programs.get(target), "export_fields", None) or {}).items()
                                if target and not origin else ()):
                if f"{name}.{field}" not in module:
                    module[f"{name}.{field}"] = held
                    program.origins_moved = True
        if types != (getattr(program, "type_imports", None) or {}):
            program.type_imports = types
            # origins recorded before the alias was known name its import path
            # (`this.db` = `../db/database.interface.DBSchema`): drop them so they are found again
            stale = tuple(str(program.imports[n]) for n in types if n in (program.imports or {}))
            def fresh(v: str) -> bool:
                return not any(v == s or v.startswith(s + ".") for s in stale)
            kept = {proc: {k: v for k, v in held.items() if fresh(v)}
                    for proc, held in (getattr(program, "param_origins", None) or {}).items()}
            # a callee id built on the import path, whoever gave it (the frontend types
            # `this.db.update` from the parameter's declared type), is found again from the origin
            for proc in program.procedures.values():
                for i in _instrs(proc):
                    if isinstance(i, Call) and i.canonical and not fresh(str(i.canonical)):
                        i.canonical = None
                        i.canonical_by_origin = None
                        i.pack_spec = None
            annotate(program, kept)
            program.origins_moved = True
        moved: Dict[str, str] = {}                      # a module's call -> the id it took
        for proc in program.procedures.values():
            for i in _instrs(proc):
                if isinstance(i, Call) and i.canonical is not None and i.canonical.startswith("."):
                    typed = _through_declared_return(key, i.canonical, programs, resolve)
                    if typed:
                        i.canonical = typed
                        program.origins_moved = True
                if not isinstance(i, Call):
                    continue
                text = _call_text(i)
                head, dot, rest = (text or "").partition(".")
                if i.canonical is not None:
                    # an id the import path gave (`@/lib/db.prisma.invite.update`) is replaced
                    # by the value the module exports, like a call with no id
                    written = str((getattr(program, "imports", None) or {}).get(head, ""))
                    if not (dot and head in bound and written and i.canonical == f"{written}.{rest}"):
                        continue
                if dot and head in bound and rest and head not in _definitions(proc):
                    i.canonical = f"{bound[head]}.{rest}"      # `reporting.query()`, reporting a pool
                    program.origins_moved = True
                    continue
                if not text or not text.startswith("."):
                    continue
                cut = len(text)
                while True:
                    cut = text.rfind(".", 0, cut)
                    if cut <= 0:
                        break
                    target = resolve(key, text[:cut])
                    if target is not None:
                        origin = getattr(programs.get(target), "export_origin", None)
                        field, _, rest = text[cut + 1:].partition(".")
                        held = (getattr(programs.get(target), "export_fields", None) or {}).get(field)
                        if origin:
                            i.canonical = f"{origin}.{text[cut + 1:]}"
                        elif held and rest:                 # `models.sequelize.query`
                            i.canonical = f"{held}.{rest}"
                        if i.canonical is not None:
                            program.origins_moved = True    # the packs' rules meet it now
                            moved[text] = i.canonical
                        break
        if moved:
            _follow_moved(program, moved)


def _follow_moved(program, moved: Dict[str, str]) -> None:
    """Values computed from a call on a project module before the module's value was known
    (`coupon = Coupon.findOne(...)`, held as `./models/coupon.findOne`) take the call's new id, and
    so do the ids of calls on them (`coupon.save()` -> `mongoose.model.findOne.save`)."""
    heads = sorted(moved, key=len, reverse=True)

    def renamed(value: str) -> Optional[str]:
        for h in heads:
            if value == h or value.startswith(h + "."):
                return moved[h] + value[len(h):]
        return None
    for proc in program.procedures.values():
        for i in _instrs(proc):
            if isinstance(i, Call) and i.canonical is not None and i.canonical.startswith(".") \
                    and getattr(i, "canonical_by_origin", None) == i.canonical:
                new = renamed(str(i.canonical))
                if new:
                    _set(i, new)
                    i.pack_spec = None
    for held in (getattr(program, "value_origins", None) or {}).values():
        for name, value in list(held.items()):
            new = renamed(str(value)) if str(value).startswith(".") else None
            if new:
                held[name] = new


def _declared_returns(program) -> Dict[str, str]:
    """`Class.method` -> the library type its TypeScript declaration says it returns
    (`getRepository(...): Repository<E>` with `Repository` imported from typeorm is
    `typeorm.Repository`). A type the file declares or imports from the project names nothing."""
    cached = getattr(program, "_declared_returns", None)
    if cached is not None:
        return cached
    imports = {k: str(v) for k, v in (getattr(program, "imports", None) or {}).items()}
    imports.update(_local_type_aliases(program, imports))
    # overloads are kept apart (`getRepository`, `getRepository#2`, ...): a method returns a type
    # when every overload that declares a library type declares the same one, and none declares
    # a project type
    found: Dict[str, Set[Optional[str]]] = {}
    for proc in program.procedures.values():
        written = getattr(proc, "return_type", "") or ""
        if not written:
            continue
        head, _, rest = written.partition(".")
        module = imports.get(head)
        value = (f"{module}.{rest}" if rest else module) if module and not module.startswith(".") else None
        found.setdefault(proc.name.split("#", 1)[0], set()).add(value)
    out: Dict[str, str] = {name: next(iter(values)) for name, values in found.items()
                           if len(values) == 1 and None not in values}
    program._declared_returns = out
    return out


def _through_declared_return(key, canonical: str, programs, resolve) -> Optional[str]:
    """`../conn.TransactionalConnection.getRepository.update` -> `typeorm.Repository.update` when
    that project method is declared to return a library type: a call on its result is a call on
    that type. None when the module, the method or its declared type is unknown."""
    cut = len(canonical)
    while True:
        cut = canonical.rfind(".", 0, cut)
        if cut <= 0:
            return None
        target = resolve(key, canonical[:cut])
        if target is None:
            continue
        returns = _declared_returns(programs.get(target)) if programs.get(target) is not None else {}
        parts = canonical[cut + 1:].split(".")
        for n in range(len(parts) - 1, 0, -1):          # the longest `Class.method` it has
            owner = ".".join(parts[:n])
            if owner in returns:
                return ".".join([returns[owner]] + parts[n:])
        return None


# -- what library calls return ------------------------------------------------------------------

_PASSES: Dict[str, Dict[str, int]] = {}
_DELEGATES: Dict[str, Dict[str, Tuple[int, Tuple[str, ...]]]] = {}


def passes(language: str) -> Dict[str, int]:
    """Call id -> the position of the argument the call returns (`contextlib.closing(x)` is x)."""
    load()
    return _PASSES.get("javascript" if (language or "").lower() == "typescript" else (language or "").lower(), {})


def delegate_params(language: str, call_id: str, arg: int) -> Tuple[str, ...]:
    """The parameter types of the delegate a library call takes at argument `arg` (C#
    `services.AddCors(options => ...)`: `CorsOptions`); empty when the data says nothing."""
    load()
    entry = _DELEGATES.get((language or "").lower(), {}).get(call_id)
    return entry[1] if entry is not None and entry[0] == arg else ()


@lru_cache(maxsize=None)
def load(path: Path = PATH) -> Dict[str, Tuple[Dict[str, str], Dict[str, Tuple[str, ...]]]]:
    """language -> (call id -> returned type, type or class -> spec receiver names)."""
    data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    out = {}
    for lang, table in data.items():
        if not isinstance(table, dict) or set(table) - {"returns", "receivers", "passes", "delegates"}:
            raise ValueError(f"{Path(path).name}: [{lang}] holds only returns, receivers, passes and delegates")
        passes = table.get("passes", {})
        if not all(isinstance(k, str) and isinstance(v, int) and v >= 0 for k, v in passes.items()):
            raise ValueError(f"{Path(path).name}: [{lang}.passes] maps call ids to the argument they return")
        _PASSES[lang] = dict(passes)
        delegates = table.get("delegates", {})
        if not all(isinstance(v, dict) and set(v) == {"arg", "params"} and isinstance(v["arg"], int)
                   and v["arg"] >= 0 and isinstance(v["params"], list) and v["params"]
                   and all(isinstance(t, str) and t for t in v["params"]) for v in delegates.values()):
            raise ValueError(f"{Path(path).name}: [{lang}.delegates] maps call ids to {{arg, params}}")
        _DELEGATES[lang] = {k: (v["arg"], tuple(v["params"])) for k, v in delegates.items()}
        returns, receivers = table.get("returns", {}), table.get("receivers", {})
        if not all(isinstance(k, str) and isinstance(v, str) and v for k, v in returns.items()):
            raise ValueError(f"{Path(path).name}: [{lang}.returns] maps call ids to a type name")
        if not all(isinstance(v, list) and v and all(isinstance(n, str) and n for n in v)
                   for v in receivers.values()):
            raise ValueError(f"{Path(path).name}: [{lang}.receivers] maps a type to spec receiver names")
        out[lang] = (dict(returns), {k: tuple(v) for k, v in receivers.items()})
    return out


def _without_arguments(text: str) -> str:
    """`sqlite3.connect("x").execute` -> `sqlite3.connect.execute`: a chained call's id is
    written with the argument text of the calls in it."""
    out, depth, quote = [], 0, ""
    for ch in text:
        if quote:
            if ch == quote:
                quote = ""
            continue
        if depth and ch in "\"'`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif not depth:
            out.append(ch)
    return "".join(out)


def stand_ins(language: str) -> frozenset:
    """The receiver names the language's spec table writes typed rows under (`cursor`, `logger`):
    a row under one applies to a value of a type that names it, never to a variable so called."""
    lang = "javascript" if (language or "").lower() == "typescript" else (language or "").lower()
    _, receivers = load().get(lang, ({}, {}))
    return frozenset(n for names in receivers.values() for n in names)


def by_name(key: str, language: str) -> bool:
    """May a spec row be found by the written name `key`? Not when its head is a stand-in (a
    type's receiver name): such a row is found through the value's type only."""
    return key.split(".", 1)[0] not in stand_ins(language) if "." in key else True


def typed_names(canonical: str, language: str, extra: Optional[Dict[str, str]] = None) -> List[str]:
    """Spec keys for a call id whose receiver is a typed library value (most specific first);
    empty when no part of the id is a call whose return type is known. `extra`: more call id ->
    type facts (a pack's `[[returns]]`: what a project's own helper returns)."""
    lang = "javascript" if (language or "").lower() == "typescript" else (language or "").lower()
    returns, receivers = load().get(lang, ({}, {}))
    if extra:
        returns = {**returns, **extra}
    parts = _without_arguments(canonical).split(".")
    typ: Optional[str] = None
    i = 0
    while i < len(parts) - 1:                           # the last part is the method called
        for j in range(len(parts) - 1, i, -1):          # longest call id first
            key = ".".join(([typ] if typ else []) + parts[i:j]) if typ else ".".join(parts[i:j])
            if key in returns:
                typ, i = returns[key], j
                break
        else:
            if typ is None:                             # an instance of a class (`new pg.Pool()`)
                cls = next((".".join(parts[:j]) for j in range(len(parts) - 1, 0, -1)
                            if ".".join(parts[:j]) in receivers), None)
                if cls is None:
                    return []
                typ, i = cls, len(cls.split("."))
                continue
            break
    if typ is None:
        return []
    if i != len(parts) - 1:                             # members after the type: `HttpRequest.QueryString.Get`
        return [".".join([typ] + parts[i:])]
    method = parts[-1]
    return [f"{typ}.{method}"] + [f"{r}.{method}" for r in receivers.get(typ, ())]


__all__ = ["annotate", "by_name", "delegate_params", "load", "origin_in_scope", "same_file_parameter_origins", "stand_ins",
           "typed_names"]
