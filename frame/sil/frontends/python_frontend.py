"""
Python to Frame SIL Frontend.

This module translates Python source code to Frame SIL using tree-sitter
for parsing. It handles:
- Function definitions
- Assignments and expressions
- Function calls (with taint source/sink detection)
- Control flow (if/else, while, for)
- String operations (concatenation, f-strings)
- Class methods
"""

import ast
import operator
import re
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field

try:
    import tree_sitter_python as tspython
    from tree_sitter import Language, Parser, Node as TSNode
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False
    TSNode = Any  # Type hint fallback

from frame.sil.types import (
    LITERAL_COLLECTION,
    Ident, PVar, Typ, TypeKind, Location,
    Exp, ExpVar, ExpConst, ExpBinOp, ExpUnOp,
    ExpFieldAccess, ExpIndex, ExpStringConcat, ExpCall, ExpTernary,
    var, const
)
from frame.sil.instructions import (
    Instr, Load, Store, Alloc, Free, Prune, Call, Assign, Return, ReturnedResponse,
    TaintSource, TaintSink, Sanitize,
    TaintKind, SinkKind, PruneKind, resolve_sink_kind
)
from frame.sil.frontends._python_types import infer_canonicals
from frame.sil.frontends import _credential_sinks
from frame.sil.procedure import Procedure, Node, NodeKind, ProcSpec, Program
from frame.sil.frontends._syntax import first_syntax_error_line
from frame.sil.loop_exit import body_can_exit_loop
from frame.sil.specs.parser_hardening import load as _parser_hardening
from frame.sil.specs.python_specs import PYTHON_SPECS
from frame.sil.metadata import (
    ClassInfo, ImportTable, annotate_program_calls, parse_annotation,
)
from frame.sil.packs import default_packs, finish_program


_FOLD_LIMIT = 10 ** 18
_FOLD_BINOPS = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
                ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Div: operator.truediv}
_FOLD_COMPARISONS = {ast.Lt: operator.lt, ast.LtE: operator.le, ast.Gt: operator.gt,
                     ast.GtE: operator.ge, ast.Eq: operator.eq, ast.NotEq: operator.ne}


def _fold_literal_condition(text: str) -> Optional[bool]:
    """The value of a condition written only with integer literals (`7 * 18 > 200`), else None.

    Read from Python's own syntax tree, never `eval`: the scanned code is untrusted. Only
    bounded arithmetic is allowed (no `**` or shifts, every value within 10**18), so a file
    holding `a if 9**9**9 > 1 else b` cannot stall the scan."""
    if len(text) > 200:
        return None
    try:
        tree = ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError):
        return None

    def bounded(v):
        if not isinstance(v, bool) and isinstance(v, (int, float)) and abs(v) > _FOLD_LIMIT:
            raise ValueError("too large to fold")
        return v

    def ev(n):
        if isinstance(n, ast.Constant) and type(n.value) in (int, bool):
            return n.value
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd, ast.Not)):
            v = ev(n.operand)
            return (not v) if isinstance(n.op, ast.Not) else bounded(-v if isinstance(n.op, ast.USub) else v)
        if isinstance(n, ast.BinOp) and type(n.op) in _FOLD_BINOPS:
            return bounded(_FOLD_BINOPS[type(n.op)](ev(n.left), ev(n.right)))
        if isinstance(n, ast.Compare) and all(type(o) in _FOLD_COMPARISONS for o in n.ops):
            left = ev(n.left)
            for op, right_node in zip(n.ops, n.comparators):
                right = ev(right_node)
                if not _FOLD_COMPARISONS[type(op)](left, right):
                    return False
                left = right
            return True
        if isinstance(n, ast.BoolOp):
            values = [bool(ev(v)) for v in n.values]
            return all(values) if isinstance(n.op, ast.And) else any(values)
        raise ValueError("not a literal condition")

    try:
        result = ev(tree)
    except (ValueError, ArithmeticError, RecursionError):
        return None
    return result if isinstance(result, bool) else None


class PythonFrontend:
    """
    Translates Python source code to Frame SIL.

    Usage:
        frontend = PythonFrontend()
        program = frontend.translate(source_code, "example.py")

        # Now use SILTranslator to generate vulnerability checks
        from frame.sil import SILTranslator
        translator = SILTranslator(program)
        checks = translator.translate_program()
    """

    packs = None   # a frame.sil.packs.PackSet; None = the built-in packs

    def __init__(self, specs: Dict[str, ProcSpec] = None):
        """
        Initialize the Python frontend.

        Args:
            specs: Library specifications (defaults to PYTHON_SPECS)
        """
        if not TREE_SITTER_AVAILABLE:
            raise ImportError(
                "tree-sitter and tree-sitter-python are required. "
                "Install with: pip install tree-sitter tree-sitter-python"
            )

        self.parser = Parser(Language(tspython.language()))
        self.specs = specs or PYTHON_SPECS

        # State during translation
        self._filename = "<unknown>"
        self._source = ""
        self._current_proc: Optional[Procedure] = None
        self._current_node: Optional[Node] = None
        self._node_counter = 0
        self._ident_counter = 0
        self._current_class: Optional[str] = None
        self._imports = ImportTable()
        self._file_bound: Set[str] = set()
        self._unlowered: Dict[str, int] = {}
        self._aliases: Dict[str, Exp] = {}     # comprehension loop variables while lowering one
        self._hoisted: Dict[int, Exp] = {}     # conditional expressions lowered as branches, by node id
        self._try_depth = 0

    def translate(self, source_code: str, filename: str = "<unknown>") -> Program:
        """
        Translate Python source code to SIL Program.

        Args:
            source_code: Python source code string
            filename: Source file name for error reporting

        Returns:
            SIL Program containing all translated procedures
        """
        self._filename = filename
        self._source = source_code
        self._nested_in: Dict[Tuple[int, int], Procedure] = {}   # nested def span -> enclosing proc
        self._source_bytes = source_code.encode("utf-8")
        self._node_counter = 0
        self._ident_counter = 0

        # Parse source code
        tree = self.parser.parse(self._source_bytes)

        # Create program with library specs
        program = Program(library_specs=self.specs.copy(), language="python")
        program.source_files.append(filename)
        program.syntax_error_line = first_syntax_error_line(tree.root_node)

        self._module_root = tree.root_node
        self._imports = self._collect_imports(tree.root_node)
        program.imports = self._imports.as_dict()
        self._file_bound = self._bound_names(tree.root_node)
        self._dynamic_attr_heads: Set[str] = set()
        self._unlowered: Dict[str, int] = {}
        self._hoisted = {}
        self._dicts_are_queries = self._pack_says_dict_queries()

        # Walk top-level definitions
        self._const_tables = self._collect_const_tables(tree.root_node)
        self._key_dicts = self._constant_key_dicts(tree.root_node)
        self._key_nodes = self._dict_key_nodes(tree.root_node)
        self._program_ref = program
        self._translate_module(tree.root_node, program)
        program.dynamic_attr_heads = sorted(self._dynamic_attr_heads)
        program.unlowered_syntax = dict(self._unlowered)

        infer_canonicals(tree.root_node, program, self._imports, self._get_text)
        annotate_program_calls(program, self._imports)
        self._alias_specs_by_canonical(program)
        program.import_wildcards = list(self._imports.wildcards)
        self._record_registrations(tree.root_node, program)
        self._record_closures(program)
        finish_program(program, self.packs, source_code)
        return program

    def _record_closures(self, program: Program) -> None:
        """A function defined inside another (`Procedure.parent`) and the enclosing functions'
        names it reads (`Procedure.captures`: their parameters and assigned names, which it does
        not bind itself), so a closure sees its enclosing functions' values and a wrapper's call
        of a decorator's parameter (`f(user, *args)`) finds the decorated function."""
        by_span = {p.span: p for p in program.procedures.values() if p.span}
        for span, outer in self._nested_in.items():
            proc = by_span.get(span)
            if proc is None or outer.name not in program.procedures:
                continue
            proc.parent = outer.name

        def bound(p: Procedure) -> Set[str]:
            names = {q.name for q, _ in p.params}
            for node in p.nodes.values():
                for instr in node.instrs:
                    if isinstance(instr, Assign):
                        names.add(str(instr.id))
            return names

        def read(p: Procedure) -> Set[str]:
            names: Set[str] = set()
            for node in p.nodes.values():
                for instr in node.instrs:
                    if isinstance(instr, Call):
                        names.add(instr.get_full_name().strip('"').split(".", 1)[0])
                        exps = [a for a, _ in instr.args]
                    else:
                        exps = [getattr(instr, a) for a in ("exp", "value", "condition") if hasattr(instr, a)]
                    for e in exps:
                        if isinstance(e, Exp):
                            names.update(str(v) for v in e.free_vars())
            return names

        for proc in program.procedures.values():
            if not proc.parent:
                continue
            own, outer_names = bound(proc), set()
            scope = program.procedures.get(proc.parent)
            seen: Set[str] = set()
            while scope is not None and scope.name not in seen:
                seen.add(scope.name)
                outer_names |= bound(scope)
                scope = program.procedures.get(scope.parent) if scope.parent else None
            proc.captures = sorted((read(proc) & outer_names) - own)

    def _callee_chain(self, node: TSNode) -> Optional[Tuple[str, Tuple[str, ...]]]:
        """(`app`, ("router", "add_get")) for `app.router.add_get`: the name a callee is reached
        from and the attributes after it (calls in between are the values they return)."""
        rest: List[str] = []
        cur: Optional[TSNode] = node
        while cur is not None:
            if cur.type == "identifier":
                return self._get_text(cur), tuple(reversed(rest))
            if cur.type == "attribute":
                attr = cur.child_by_field_name("attribute")
                if attr is None:
                    return None
                rest.append(self._get_text(attr))
                cur = cur.child_by_field_name("object")
            elif cur.type == "call":
                cur = cur.child_by_field_name("function")
            elif cur.type in ("parenthesized_expression", "await"):
                cur = next((c for c in cur.named_children if c.type != "comment"), None)
            else:
                return None
        return None

    def _value_id(self, node: TSNode, scope: str, program: Program) -> Optional[str]:
        """The callee id of an expression by what its values are (value_origins): `app` bound to
        `web.Application()` is `aiohttp.web.Application`, an imported name what it imports.
        None when anything is unknown."""
        from frame.sil.value_origins import origin_in_scope
        t = node.type
        if t in ("parenthesized_expression", "await"):
            inner = next((c for c in node.named_children if c.type != "comment"), None)
            return self._value_id(inner, scope, program) if inner is not None else None
        if t == "identifier":
            return origin_in_scope(program, scope, self._get_text(node))
        if t == "attribute":
            obj, attr = node.child_by_field_name("object"), node.child_by_field_name("attribute")
            base = self._value_id(obj, scope, program) if obj is not None else None
            return f"{base}.{self._get_text(attr)}" if base and attr is not None else None
        if t == "call":
            fn = node.child_by_field_name("function")
            return self._value_id(fn, scope, program) if fn is not None else None
        return None

    def _record_registrations(self, root: TSNode, program: Program) -> None:
        """Handler registrations: a call that passes a function of this file or a reference to one
        (`app.router.add_get("/x", handler)`, `path("x/", views.show)`), and a decorator call
        (`@routes.get("/x")`), each kept as a `Registration` for the project step
        (frame/sil/registrations.py). A function of this file gets the callee among its
        `registered_via`, as written and by the value origin of the name it is reached from
        (`aiohttp.web.Application.router.add_get`), so a pack names a framework's registration
        call, not a variable."""
        from frame.sil.registrations import Registration
        from frame.sil.value_origins import annotate as annotate_value_origins
        annotate_value_origins(program)
        by_span = {p.span: p for p in program.procedures.values() if p.span}
        functions: Dict[str, List[Procedure]] = {}
        for p in program.procedures.values():
            if p.span and not p.is_method:
                functions.setdefault(p.simple_name, []).append(p)

        def scope_of(n: TSNode) -> str:
            cur = n.parent
            while cur is not None:
                if cur.type == "function_definition":
                    proc = by_span.get((cur.start_byte, cur.end_byte))
                    if proc is not None:
                        return proc.name
                cur = cur.parent
            return "<module>"

        def register(call_or_callee: TSNode, callee: TSNode, scope: str, arg_index: int,
                     target: Optional[Procedure], ref: Optional[str]) -> None:
            callee_text = self._get_text(callee)
            chain = self._callee_chain(callee)
            callee_id = self._value_id(callee, scope, program)
            program.registrations.append(Registration(
                scope=scope, callee_text=callee_text, root=chain[0] if chain else None,
                rest=chain[1] if chain else (), arg_index=arg_index,
                target=target.name if target is not None else None, ref=ref,
                line=call_or_callee.start_point[0] + 1))
            if target is None:
                return
            for via in [callee_text] + ([callee_id] if callee_id and callee_id != callee_text else []):
                if via not in target.registered_via:
                    target.registered_via.append(via)

        from frame.sil.packs.apply import _detected
        packs = self.packs if getattr(self, "packs", None) is not None else default_packs()
        wrappers = {w for pack in packs.for_language("python") if pack.wrappers and _detected(pack, program)
                    for w in pack.wrappers}

        def unwrap(a: TSNode, scope: str) -> TSNode:
            """`login_required(views.show)`, `cache_page(60)(views.show)`: a pack's wrapper call
            returns the handler wrapped, called with the same arguments."""
            for _ in range(4):
                if a.type != "call" or not wrappers:
                    return a
                fn, args = a.child_by_field_name("function"), a.child_by_field_name("arguments")
                if fn is None or args is None or self._value_id(fn, scope, program) not in wrappers:
                    return a
                first = next((c for c in args.named_children if c.type not in ("keyword_argument", "comment")), None)
                if first is None:
                    return a
                a = first
            return a

        # A file with `from m import *` binds public names the frontend cannot see one-by-one;
        # the project step (ProjectIndex._apply_star_imports) can, so a bare public name handed to
        # a registration call is recorded as a ref to resolve there (an unresolved ref is dropped).
        star_stack = [root]
        has_star_import = False
        while star_stack:
            sn = star_stack.pop()
            if sn.type == "wildcard_import":
                has_star_import = True
                break
            star_stack.extend(sn.children)

        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type == "decorator":
                expr = next((c for c in n.named_children if c.type != "comment"), None)
                definition = n.parent.child_by_field_name("definition") if n.parent is not None else None
                if expr is None or definition is None or definition.type != "function_definition":
                    continue
                proc = by_span.get((definition.start_byte, definition.end_byte))
                if proc is not None and expr.type in ("identifier", "attribute") \
                        and self._callee_chain(expr) is not None:
                    # `@token_required`: the function is passed to the decorator, whose wrapper calls it
                    entry = (self._get_text(expr), 0)
                    if entry not in proc.passed_as:
                        proc.passed_as.append(entry)
                if expr.type != "call":
                    continue
                fn = expr.child_by_field_name("function")
                if proc is not None and fn is not None:
                    register(expr, fn, scope_of(n.parent), -1, proc, None)
            elif n.type == "call":
                fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
                if fn is None or args is None or args.type != "argument_list":
                    continue
                scope = scope_of(n)
                positional = [a for a in args.named_children if a.type not in ("keyword_argument", "comment")]
                imported = program.imports or {}
                for i, a in enumerate(positional):
                    a = unwrap(a, scope)
                    if a.type == "identifier":            # a function of this file, or one imported
                        name = self._get_text(a)
                        same = functions.get(name, [])
                        if len(same) == 1:
                            register(n, fn, scope, i, same[0], None)
                        elif not same and (name in imported
                                           or (has_star_import and not name.startswith("_"))):
                            register(n, fn, scope, i, None, name)
                    elif a.type == "attribute":           # a function of an imported module (`views.show`)
                        chain = self._callee_chain(a)
                        if chain is not None and chain[0] in imported:
                            register(n, fn, scope, i, None, self._get_text(a))

    def _spec(self, name: str) -> Optional[ProcSpec]:
        """The spec row for a written name, or for what the file's imports make it (`session.get`
        after `from flask import session` is `flask.session.get`)."""
        from frame.sil.value_origins import stand_ins
        head = name.split(".", 1)[0]
        if "." in name and head in stand_ins("python") and head not in self._imports.names:
            return None                      # a type's row (`cursor.execute`): by the value's type only
        spec = self.specs.get(name)
        if spec is None:
            resolved = self._imports.resolve(name)
            if resolved and resolved != name:
                spec = self.specs.get(resolved)
        return spec

    def _alias_specs_by_canonical(self, program: Program) -> None:
        """The built-in specs are keyed by the fully qualified name (`lxml.etree.fromstring`),
        but code calls them through the file's own import names (`from lxml import etree`,
        `import xml.etree.ElementTree as ET`, `from os import system`). Make the written
        name resolve to the spec of its canonical id, so the spec applies however it was
        imported. Only names bound by an import are aliased, and a name the file defines
        itself never is."""
        imported = set(self._imports.names)
        local = {n.split("#", 1)[0] for n in program.procedures}
        for proc in program.procedures.values():
            for node in proc.nodes.values():
                for instr in node.instrs:
                    if not isinstance(instr, Call) or not instr.canonical:
                        continue
                    func = str(getattr(instr.func, "value", instr.func))
                    if func == instr.canonical or func in program.library_specs or func in local:
                        continue
                    if func.split(".", 1)[0] not in imported:
                        continue
                    spec = program.library_specs.get(instr.canonical)
                    if spec is not None:
                        program.library_specs[func] = spec
        # rows under a canonical id an import binds locally (`from flask import session`: the row
        # `flask.session.get` is `session.get` in this file), for lookups by written name outside a
        # call instruction (`session["uid"]` inside an expression)
        for local_name, qualified in self._imports.names.items():
            if local_name in local:
                continue
            q = str(qualified)
            for key in [k for k in program.library_specs if k == q or k.startswith(q + ".")]:
                program.library_specs.setdefault(local_name + key[len(q):], program.library_specs[key])

    _const_tables: frozenset = frozenset()
    _saw_yield = False

    def _collect_const_tables(self, root: TSNode) -> frozenset:
        """Module-level names bound exactly once to a dict literal whose values are all literals
        (`HOOKS = {"slack": "https://..."}`): looking one up with an attacker-chosen key yields one
        of the table's own constants, never the key (`HOOKS[name]`, `HOOKS.get(name, default)`)."""
        seen: Dict[str, int] = {}
        tables = set()
        for stmt in root.children:
            if stmt.type != "expression_statement" or not stmt.named_children:
                continue
            node = stmt.named_children[0]
            if node.type != "assignment":
                continue
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if left is None or left.type != "identifier":
                continue
            name = self._get_text(left)
            seen[name] = seen.get(name, 0) + 1
            if right is not None and right.type == "dictionary" and all(
                    pair.type != "pair" or (pair.child_by_field_name("value") is not None
                                            and pair.child_by_field_name("value").type
                                            in ("string", "integer", "float", "true", "false", "none"))
                    for pair in right.named_children) and all(
                    pair.type == "pair" for pair in right.named_children):
                tables.add(name)
        # Any other write to the name (augmented, global rebinding in a function) is not tracked,
        # so only never-reassigned module-level bindings count.
        return frozenset(n for n in tables if seen.get(n) == 1 and not self._reassigned_elsewhere(root, n))

    def _reassigned_elsewhere(self, root: TSNode, name: str) -> bool:
        needle = f"global {name}"
        return needle in self._source.decode() if isinstance(self._source, bytes) else needle in self._source

    def _is_const_table_lookup(self, node: TSNode) -> bool:
        """`TABLE[key]` or `TABLE.get(key[, default])` on a constant table."""
        if node.type == "subscript":
            base = node.child_by_field_name("value")
            return base is not None and base.type == "identifier" and self._get_text(base) in self._const_tables
        if node.type == "call":
            func = node.child_by_field_name("function")
            if func is not None and func.type == "attribute":
                obj, attr = func.child_by_field_name("object"), func.child_by_field_name("attribute")
                return (obj is not None and obj.type == "identifier" and attr is not None
                        and self._get_text(obj) in self._const_tables and self._get_text(attr) == "get")
        return False

    _dicts_are_queries = False
    _key_dicts: frozenset = frozenset()
    _key_nodes: frozenset = frozenset()

    # Uses of a constant-keyed dict that cannot add a key: reads by any key, these methods,
    # these builtins, `in`, iteration and `**d` (a copy).
    _KEY_SAFE_METHODS = frozenset({"get", "keys", "values", "items", "copy", "pop", "__contains__", "__len__"})
    _KEY_SAFE_READERS = frozenset({"len", "sorted", "list", "tuple", "set", "frozenset", "iter", "reversed",
                                   "enumerate", "min", "max", "any", "all", "str", "repr", "print", "bool",
                                   "isinstance"})
    # Builtins whose result is made of the keys of a dict they are given.
    _KEY_PRESERVING = frozenset({"sorted", "list", "tuple", "set", "frozenset", "iter", "reversed",
                                 "enumerate", "min", "max"})

    def _literal_key(self, node: Optional[TSNode]) -> bool:
        return node is not None and node.type == "string" and \
            not any(c.type == "interpolation" for c in node.children)

    def _constant_key_dicts(self, root: TSNode) -> frozenset:
        """Names whose keys are all string literals of the file: every binding is a dict literal
        with literal keys (`{}`, `dict()`), every write uses a literal key (`d["title"] = v`,
        `d.setdefault("k", v)`), and every other use only reads (`d[k]`, `d.get`, `d.items()`,
        `len(d)`, `k in d`, `for k in d`, `**d`). Any other use (`x = d`, `return d`, `f(d)`, a
        parameter, `d.update(...)`) could add a key the analysis does not see, so the name does
        not count. Iterating such a dict yields constants however tainted its values are."""
        bound: Dict[str, bool] = {}
        bad: Set[str] = set()

        def literal_dict(n: Optional[TSNode]) -> bool:
            if n is None:
                return False
            if n.type == "dictionary":
                return all(c.type == "pair" and self._literal_key(c.child_by_field_name("key"))
                           for c in n.named_children if c.type != "comment")
            if n.type == "call" and self._get_text(n.child_by_field_name("function")) == "dict" \
                    and "dict" not in self._file_bound:
                args = n.child_by_field_name("arguments")
                return args is not None and not args.named_children
            return False

        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if n.type != "identifier":
                continue
            name, parent = self._get_text(n), n.parent
            if parent is None:
                continue
            pt = parent.type
            if pt == "attribute" and parent.child_by_field_name("attribute") == n:
                continue                                     # `x.d` names an attribute
            if pt == "keyword_argument" and parent.child_by_field_name("name") == n:
                continue
            if pt == "assignment" and parent.child_by_field_name("left") == n:
                if literal_dict(parent.child_by_field_name("right")) and parent.child_by_field_name("type") is None:
                    bound[name] = True
                else:
                    bad.add(name)
                continue
            if self._key_safe_use(n, parent):
                continue
            bad.add(name)
        return frozenset(name for name in bound if name not in bad)

    def _key_safe_use(self, n: TSNode, parent: TSNode) -> bool:
        pt = parent.type
        if pt == "subscript" and parent.child_by_field_name("value") == n:
            outer = parent.parent
            written = outer is not None and (
                (outer.type in ("assignment", "augmented_assignment") and outer.child_by_field_name("left") == parent)
                or outer.type == "delete_statement")
            return not written or self._literal_key(parent.child_by_field_name("subscript"))
        if pt == "attribute" and parent.child_by_field_name("object") == n:
            call = parent.parent
            attr = self._get_text(parent.child_by_field_name("attribute"))
            if call is None or call.type != "call" or call.child_by_field_name("function") != parent:
                return False
            if attr == "setdefault":
                args = call.child_by_field_name("arguments")
                return args is not None and bool(args.named_children) and self._literal_key(args.named_children[0])
            return attr in self._KEY_SAFE_METHODS
        if pt == "argument_list":
            call = parent.parent
            fn = call.child_by_field_name("function") if call is not None else None
            if fn is None:
                return False
            if fn.type == "identifier":
                name = self._get_text(fn)
                return name in self._KEY_SAFE_READERS and name not in self._file_bound
            return fn.type == "attribute" and self._get_text(fn.child_by_field_name("attribute")) == "join"
        if pt == "comparison_operator":
            ops = [self._get_text(c) for c in parent.children if not c.is_named]
            return parent.named_children[-1] == n and any(op in ("in", "not in") for op in ops) \
                or ops == ["not", "in"] and parent.named_children[-1] == n
        if pt in ("for_statement", "for_in_clause"):
            return parent.child_by_field_name("right") == n
        if pt in ("dictionary_splat", "interpolation", "not_operator", "assert_statement"):
            return True
        if pt in ("if_statement", "elif_clause", "while_statement"):
            return parent.child_by_field_name("condition") == n      # `if d:` tests it
        return False

    def _dict_key_nodes(self, root: TSNode) -> frozenset:
        """Nodes that evaluate to keys of a constant-keyed dict, lowered as constants: `d.keys()`,
        `sorted(d)` (and the other key-preserving builtins, nested), `d` iterated by a `for` or
        a comprehension, or joined (`", ".join(d)`)."""
        if not self._key_dicts:
            return frozenset()
        out: Set[int] = set()

        def is_dict(n: Optional[TSNode]) -> bool:
            return n is not None and n.type == "identifier" and self._get_text(n) in self._key_dicts

        def keys_only(n: Optional[TSNode]) -> bool:
            if n is None or n.type != "call":
                return False
            fn, args = n.child_by_field_name("function"), n.child_by_field_name("arguments")
            positional = [a for a in (args.named_children if args is not None else [])
                          if a.type not in ("keyword_argument", "comment")]
            if fn is not None and fn.type == "attribute" and self._get_text(fn.child_by_field_name("attribute")) == "keys":
                return is_dict(fn.child_by_field_name("object")) and not positional
            if fn is not None and fn.type == "identifier" and self._get_text(fn) in self._KEY_PRESERVING \
                    and self._get_text(fn) not in self._file_bound and len(positional) == 1:
                return is_dict(positional[0]) or keys_only(positional[0])
            return False

        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.children)
            if keys_only(n):
                out.add(n.id)
            elif is_dict(n) and n.parent is not None:
                pt = n.parent.type
                if pt in ("for_statement", "for_in_clause") and n.parent.child_by_field_name("right") == n:
                    out.add(n.id)
                elif pt == "argument_list" and len(n.parent.named_children) == 1:
                    fn = n.parent.parent.child_by_field_name("function") if n.parent.parent is not None else None
                    if fn is not None and fn.type == "attribute" and \
                            self._get_text(fn.child_by_field_name("attribute")) == "join":
                        out.add(n.id)
        return frozenset(out)

    _ELEMENT_READERS = frozenset({"str", "repr", "sorted", "list", "tuple", "set", "frozenset", "reversed",
                                  "iter", "min", "max", "enumerate"})

    def _reads_every_element(self, node: TSNode) -> bool:
        """Whether the list/tuple/set literal's value is all of its elements: joined
        (`sep.join([...])`), given to an element-reading builtin, iterated, or interpolated. Not
        `+`: `["git", "log"] + [name]` builds an argv."""
        parent = node.parent
        while parent is not None and parent.type == "parenthesized_expression":
            node, parent = parent, parent.parent
        if parent is None:
            return False
        if parent.type in ("for_statement", "for_in_clause"):
            return parent.child_by_field_name("right") == node
        if parent.type == "interpolation":
            return True
        if parent.type == "argument_list" and parent.parent is not None:
            fn = parent.parent.child_by_field_name("function")
            if fn is not None and fn.type == "attribute":
                return self._get_text(fn.child_by_field_name("attribute")) == "join"
            if fn is not None and fn.type == "identifier":
                return self._get_text(fn) in self._ELEMENT_READERS and self._get_text(fn) not in self._file_bound
        return False

    def _literal_pair_value(self, node: TSNode) -> Optional[TSNode]:
        """`{"k": q, "n": 1}["k"]`: the value of the literal's pair with that literal key."""
        base, key = node.child_by_field_name("value"), node.child_by_field_name("subscript")
        while base is not None and base.type == "parenthesized_expression" and base.named_children:
            base = base.named_children[0]
        if base is None or base.type != "dictionary" or not self._literal_key(key):
            return None
        found = None
        for pair in base.named_children:
            if pair.type != "pair":
                return None                              # `**other` may hold the key
            k = pair.child_by_field_name("key")
            if not self._literal_key(k):
                return None
            if self._get_text(k)[1:-1] == self._get_text(key)[1:-1] and self._get_text(k)[0] in "'\"":
                found = pair.child_by_field_name("value")
        return found

    def _items_targets(self, right: Optional[TSNode], left: Optional[TSNode]):
        """`for k, v in d.items()` over a constant-keyed dict: (key target, value target, d)."""
        if right is None or left is None or right.type != "call":
            return None
        fn, args = right.child_by_field_name("function"), right.child_by_field_name("arguments")
        if fn is None or fn.type != "attribute" or self._get_text(fn.child_by_field_name("attribute")) != "items" \
                or (args is not None and args.named_children):
            return None
        obj = fn.child_by_field_name("object")
        if obj is None or obj.type != "identifier" or self._get_text(obj) not in self._key_dicts:
            return None
        names = [c for c in left.named_children] if left.type in ("pattern_list", "tuple_pattern", "list_pattern") else []
        if len(names) != 2 or any(c.type != "identifier" for c in names):
            return None
        return names[0], names[1], self._get_text(obj)

    def _bound_names(self, root: TSNode) -> Set[str]:
        """Plain names the file itself binds (def, class, assignment, parameter): a builtin
        such as `getattr` that the file redefines is no longer the builtin."""
        bound: Set[str] = set()
        stack = [root]
        while stack:
            n = stack.pop()
            target = None
            if n.type in ("function_definition", "class_definition"):
                target = n.child_by_field_name("name")
            elif n.type in ("assignment", "augmented_assignment"):
                target = n.child_by_field_name("left")
            elif n.type in ("default_parameter", "typed_default_parameter"):
                target = n.child_by_field_name("name")
            elif n.type == "typed_parameter" and n.named_children:
                target = n.named_children[0]
            elif n.type == "parameters":
                bound.update(self._get_text(c) for c in n.named_children if c.type == "identifier")
            if target is not None and target.type == "identifier":
                bound.add(self._get_text(target))
            stack.extend(n.children)
        return bound

    def _collect_imports(self, root: TSNode) -> ImportTable:
        """Local name -> qualified name for every `import` in the file (function-local
        ones included: a name bound to two different modules is dropped)."""
        table = ImportTable()
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "import_statement":
                for c in n.named_children:
                    if c.type == "dotted_name":
                        full = self._get_text(c)
                        table.bind(full.split(".", 1)[0], full.split(".", 1)[0])
                    elif c.type == "aliased_import":
                        name, alias = c.child_by_field_name("name"), c.child_by_field_name("alias")
                        if name is not None and alias is not None:
                            table.bind(self._get_text(alias), self._get_text(name))
                continue
            if n.type == "import_from_statement":
                module = n.child_by_field_name("module_name")
                mod = self._get_text(module) if module is not None else ""
                for c in n.named_children:
                    if module is not None and c.id == module.id:
                        continue
                    if c.type == "wildcard_import":
                        table.wildcards.append(mod)
                    elif c.type == "dotted_name":
                        name = self._get_text(c)
                        table.bind(name, f"{mod}.{name}" if not mod.endswith(".") else f"{mod}{name}")
                    elif c.type == "aliased_import":
                        name, alias = c.child_by_field_name("name"), c.child_by_field_name("alias")
                        if name is not None and alias is not None:
                            nm = self._get_text(name)
                            table.bind(self._get_text(alias),
                                       f"{mod}.{nm}" if not mod.endswith(".") else f"{mod}{nm}")
                continue
            stack.extend(n.children)
        return table.finish()

    def _literal_fields(self, call_node: TSNode) -> dict:
        """`Call.literal_keys` / `Call.literal_reads`: the string-key paths of the dict literals in
        the call's arguments, under the argument's position or keyword (`update_one(q, {"$inc":
        {"stock": -1}})` -> 1.$inc, 1.$inc.stock), and the names a non-dict value reads."""
        args_node = call_node.child_by_field_name("arguments")
        keys: List[str] = []
        reads: Dict[str, List[str]] = {}
        stack = []
        position = 0
        for child in (args_node.named_children if args_node else []):
            if child.type == "comment":
                continue
            if child.type == "keyword_argument":
                name, value = child.child_by_field_name("name"), child.child_by_field_name("value")
                if name is not None and value is not None:
                    stack.append((value, self._get_text(name), 0))
                continue
            stack.append((child, str(position), 0))
            position += 1
        while stack and len(keys) < 96:
            node, path, depth = stack.pop()
            if depth > 6:
                continue
            if node.type == "dictionary":
                for pair in node.named_children:
                    k, v = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                    if pair.type != "pair" or k is None or k.type != "string":
                        continue
                    sub = f"{path}.{self._get_string_content(k)}"
                    keys.append(sub)
                    if v is None:
                        continue
                    if v.type in ("dictionary", "list", "tuple"):
                        stack.append((v, sub, depth + 1))
                    else:
                        names = self._names_read(v)
                        if names:
                            reads[sub] = names
            elif node.type in ("list", "tuple", "parenthesized_expression"):
                stack.extend((c, path, depth + 1) for c in node.named_children)
        return {"literal_keys": keys or None, "literal_reads": reads or None}

    def _names_read(self, node: TSNode, limit: int = 8) -> List[str]:
        """Variables and dotted attribute paths an expression reads (`Wallet.balance - amt` ->
        Wallet.balance, amt), lambdas excluded."""
        out: List[str] = []
        stack = [node]
        while stack and len(out) < limit:
            n = stack.pop()
            if n.type == "lambda":
                continue
            if n.type == "attribute":
                text = self._get_text(n)
                if re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+", text):
                    out.append(text)
                    continue
            elif n.type == "identifier":
                out.append(self._get_text(n))
                continue
            stack.extend(reversed(n.named_children))
        return out

    def _dict_kwargs(self, call_node: TSNode) -> Optional[Dict[str, Dict[str, str]]]:
        """Keyword arguments written as a dict literal, with their string-keyed literal entries
        (`options={"verify_signature": False}` -> {"options": {"verify_signature": "False"}})."""
        args_node = call_node.child_by_field_name("arguments")
        out: Dict[str, Dict[str, str]] = {}
        for child in (args_node.named_children if args_node else []):
            if child.type != "keyword_argument":
                continue
            key, value = child.child_by_field_name("name"), child.child_by_field_name("value")
            if key is None or value is None or value.type != "dictionary":
                continue
            entries: Dict[str, str] = {}
            for pair in value.named_children:
                k, v = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                if pair.type == "pair" and k is not None and v is not None and k.type == "string" \
                        and v.type in ("true", "false", "none", "integer", "string"):
                    entries[self._get_string_content(k)] = self._get_text(v)
            if entries:
                out[self._get_text(key)] = entries
        return out or None

    def _kwarg_names(self, call_node: TSNode) -> Optional[List[Optional[str]]]:
        """Names of the keyword arguments, parallel to `_get_call_args` (None per
        positional argument); None when the call has no keyword argument."""
        args_node = call_node.child_by_field_name("arguments")
        partial = self._inline_partial(call_node)
        names: List[Optional[str]] = []
        if partial is not None:                    # the bound arguments come first
            bound = self._kwarg_names(partial)
            names = list(bound[1:]) if bound else [None] * (len(self._get_call_args(partial)) - 1)
        for child in (args_node.children if args_node else []):
            if child.type in ("(", ")", ",", "comment"):
                continue
            if child.type == "keyword_argument":
                value = child.child_by_field_name("value")
                if value is None:
                    continue
                key = child.child_by_field_name("name")
                names.append(self._get_text(key) if key is not None else None)
            else:
                names.append(None)
        return names if any(n is not None for n in names) else None

    # Top-level statement node types that carry executable code worth analyzing
    # as a synthetic module procedure (mirrors the cases _translate_statement
    # actually handles).
    _MODULE_STMT_TYPES = frozenset({
        "expression_statement",
        "assignment",
        "augmented_assignment",
        "if_statement",
        "while_statement",
        "for_statement",
        "try_statement",
        "with_statement",
        "match_statement",
    })

    def _translate_module(self, root: TSNode, program: Program) -> None:
        """Translate module-level definitions and top-level executable code.

        Function/class definitions each become their own procedure. Any
        remaining top-level statements (the module body, including
        ``if __name__ == "__main__":`` guards) are collected into a synthetic
        ``<module>`` procedure, so taint flowing through top-level code is still
        analyzed instead of being silently dropped.
        """
        module_stmts = []
        for child in root.children:
            if child.type == "function_definition":
                proc = self._translate_function(child, program=program)
                if proc:
                    program.add_procedure(proc)

            elif child.type == "class_definition":
                self._translate_class(child, program)

            elif child.type == "decorated_definition":
                # Handle decorated functions/classes
                definition = None
                for c in child.children:
                    if c.type in ("function_definition", "class_definition"):
                        definition = c
                        break

                if definition:
                    if definition.type == "function_definition":
                        proc = self._translate_function(definition, program=program)
                        if proc:
                            program.add_procedure(proc)
                    elif definition.type == "class_definition":
                        self._translate_class(definition, program)

            elif child.type in self._MODULE_STMT_TYPES:
                # Top-level executable statement (assignment, call, if-guard,
                # loop, with, ...). Collected into the synthetic <module> proc.
                module_stmts.append(child)

        if module_stmts:
            proc = self._translate_module_body(module_stmts, program=program)
            if proc:
                program.add_procedure(proc)

    def _translate_module_body(
        self, stmts: List[TSNode], program: Program = None
    ) -> Optional[Procedure]:
        """Build a synthetic ``<module>`` procedure from top-level statements."""
        proc = Procedure(
            name="<module>",
            params=[],
            ret_type=Typ.unknown_type(),
            loc=self._get_location(stmts[0]),
        )

        self._current_proc = proc
        self._node_counter = 0

        # Entry node
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry

        # Translate each top-level statement in order. Nested function/class
        # definitions appearing inside these statements are handled by the
        # statement translators themselves.
        for stmt in stmts:
            self._translate_statement(stmt)

        # Exit node
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id

        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)

        self._current_proc = None

        # Don't emit a procedure for modules whose top level produced no
        # executable instructions (e.g. only docstrings, constants, or bare
        # imports) — there is nothing to analyze.
        if next(proc.get_all_instrs(), None) is None:
            return None

        return proc

    def _translate_class(self, node: TSNode, program: Program) -> None:
        """Translate class definition"""
        name_node = node.child_by_field_name("name")
        class_name = self._get_text(name_node) if name_node else "UnknownClass"

        self._current_class = class_name

        bases: List[str] = []
        supers = node.child_by_field_name("superclasses")
        for c in (supers.named_children if supers is not None else ()):
            if c.type not in ("keyword_argument", "comment"):
                bases.append(self._get_text(c))
        decorators = ([self._get_text(c) for c in node.parent.children if c.type == "decorator"]
                      if node.parent is not None and node.parent.type == "decorated_definition" else [])
        fields: List[str] = []
        cbody = node.child_by_field_name("body")
        for stmt in (cbody.named_children if cbody is not None else ()):
            target = None
            if stmt.type == "expression_statement" and stmt.named_children:
                a = stmt.named_children[0]
                if a.type == "assignment":
                    target = a.child_by_field_name("left")
            if target is not None and target.type == "identifier":
                fields.append(self._get_text(target))
        program.class_info[class_name] = ClassInfo(
            name=class_name, kind="class", bases=bases,
            canonical_bases=[self._imports.resolve(b) or b for b in bases],
            annotations=[parse_annotation(d, self._imports) for d in decorators], fields=fields,
            line=node.start_point[0] + 1, end_line=node.end_point[0] + 1)

        # Find class body
        body_node = node.child_by_field_name("body")
        if body_node:
            for child in body_node.children:
                if child.type == "function_definition":
                    proc = self._translate_function(child, is_method=True, program=program)
                    if proc:
                        proc.class_name = class_name
                        proc.name = f"{class_name}.{proc.name}"
                        program.add_procedure(proc)

                elif child.type == "decorated_definition":
                    for c in child.children:
                        if c.type == "function_definition":
                            proc = self._translate_function(c, is_method=True, program=program)
                            if proc:
                                proc.class_name = class_name
                                proc.name = f"{class_name}.{proc.name}"
                                program.add_procedure(proc)
                            break

        self._current_class = None

    def _translate_function(self, node: TSNode, is_method: bool = False, program: Program = None) -> Optional[Procedure]:
        """Translate function definition to SIL Procedure"""
        # Get function name
        name_node = node.child_by_field_name("name")
        if not name_node:
            return None
        func_name = self._get_text(name_node)

        # Get parameters
        params = []
        params_node = node.child_by_field_name("parameters")
        if params_node:
            params = self._translate_parameters(params_node)

        # Create procedure
        proc = Procedure(
            name=func_name,
            params=params,
            ret_type=Typ.unknown_type(),
            loc=self._get_location(node),
            is_method=is_method,
        )
        proc.span = (node.start_byte, node.end_byte)
        proc.end_line = node.end_point[0] + 1
        if params_node is not None:
            for c in params_node.named_children:            # `*args`, `**kwargs`, also annotated
                first = c.children[0] if c.type == "typed_parameter" and c.children else c
                if first.type in ("list_splat_pattern", "dictionary_splat_pattern"):
                    proc.variadic.update(self._get_text(i) for i in first.children if i.type == "identifier")
        body = node.child_by_field_name("body")
        stack = list(body.named_children) if body is not None else []
        while stack and not proc.asserts:
            n = stack.pop()
            proc.asserts = n.type == "assert_statement"
            if n.type not in ("function_definition", "class_definition", "lambda"):
                stack.extend(n.named_children)

        # Inspect decorators (both methods and module-level route handlers).
        decorator_texts: List[str] = []
        parent = node.parent
        if parent and parent.type == "decorated_definition":
            for child in parent.children:
                if child.type == "decorator":
                    decorator_texts.append(self._get_text(child))
        for dtext in decorator_texts:
            if "@staticmethod" in dtext or "@classmethod" in dtext:
                proc.is_static = True
        proc.annotations = [parse_annotation(d, self._imports) for d in decorator_texts]
        if params_node:
            proc.param_types = self._param_type_texts(params_node)

        self._current_proc = proc
        self._node_counter = 0

        # Create entry node
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry

        body_node = node.child_by_field_name("body")

        # Translate body (pass program for nested functions)
        outer_yield, self._saw_yield = self._saw_yield, False
        if body_node:
            self._translate_block(body_node, program=program)
        if self._saw_yield:                       # a generator returns what it yielded
            self._add_instr(Return(loc=self._get_location(node), value=ExpVar(PVar("__yield"))))
        self._saw_yield = outer_yield

        # Create exit node
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id

        # Connect last node to exit
        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)

        self._current_proc = None
        return proc

    def _source_rule_index(self, program_imports_ready: bool = True):
        """Index of the source rules of the packs detected in this file (built once per
        translate); used to recognise `x = request.query.id` style attribute sources."""
        idx = getattr(self, "_attr_source_index", None)
        if idx is not None and idx[0] is self._imports:
            return idx[1]
        from ..packs.apply import _RuleIndex, _detected, default_packs
        packs = self.packs if getattr(self, "packs", None) is not None else default_packs()
        index = _RuleIndex()
        view = type("V", (), {})()
        view.imports = self._imports.as_dict()
        view.import_wildcards = list(self._imports.wildcards)
        view.procedures, view.class_info = {}, {}
        for pack in packs.for_language("python"):
            if _detected(pack, view):
                for rule in pack.rules:
                    if rule.role == "source":
                        index.add(pack, rule)
        self._attr_source_index = (self._imports, index)
        return index

    def _attribute_source_instrs(self, target: str, node: TSNode, loc: Location) -> bool:
        """`x = request.query.id` / `x = request.data`: an attribute read of a request
        container is a source when a built-in spec or a detected pack says its prefix is one.
        Lowered to a source call on that prefix so the ordinary machinery taints `x`."""
        parts: List[str] = []
        cur = node
        while cur is not None and cur.type == "attribute":
            attr = cur.child_by_field_name("attribute")
            parts.insert(0, self._get_text(attr) if attr else "")
            cur = cur.child_by_field_name("object")
        if cur is None or cur.type != "identifier" or not all(parts):
            return False
        parts.insert(0, self._get_text(cur))
        index = self._source_rule_index()
        for n in range(len(parts) - 1, 0, -1):          # longest prefix first, at least `a.b`
            prefix = ".".join(parts[:n + 1])
            spec = self._spec(prefix)
            hit = bool(spec and spec.is_taint_source())
            if not hit:
                hit = bool(index.match(self._imports.resolve(prefix), prefix))
            if not hit:
                continue
            ret_id = self._new_ident(target)
            self._add_instrs([
                Call(loc=loc, ret=(ret_id, Typ.unknown_type()), func=ExpConst.string(prefix), args=[]),
                Assign(loc=loc, id=PVar(target), exp=ExpVar(ret_id)),
            ])
            return True
        return False

    def _translate_subscript_source_assignment(
        self, target: str, subscript_node: TSNode, loc: Location
    ) -> Optional[List[Instr]]:
        """Lower `target = base[key]` to a `base.__getitem__(key)` call when
        `base.__getitem__` is a known source spec (request.args/json/form/...).

        Returns the instruction list, or None if base is not a recognized
        source (caller then falls back to generic ExpIndex handling).
        """
        base = subscript_node.child_by_field_name("value")
        key = subscript_node.child_by_field_name("subscript")
        if base is None or key is None:
            return None
        base_text = self._get_text(base)
        func_name = f"{base_text}.__getitem__"
        spec = self._spec(func_name)
        if not (spec and spec.is_taint_source()):
            # a source rule of a detected pack on the container itself
            # (`self.request.params["doc"]` with a rule on `request.params`)
            if re.fullmatch(r"[A-Za-z_][\w.]*", base_text) and \
                    self._source_rule_index().match(self._imports.resolve(base_text), base_text):
                spec = ProcSpec(is_source="user", description=f"{base_text} (framework request data)")
                func_name = base_text
            else:
                return None

        key_exp = self._translate_expression(key)
        ret_id = self._new_ident(target)
        instrs: List[Instr] = [
            Call(
                loc=loc,
                ret=(ret_id, Typ.unknown_type()),
                func=ExpConst.string(func_name),
                args=[(key_exp, Typ.unknown_type())],
            ),
            Assign(loc=loc, id=PVar(target), exp=ExpVar(ret_id)),
        ]
        kind = TaintKind(spec.is_source) if spec.is_source in [t.value for t in TaintKind] else TaintKind.USER_INPUT
        instrs.append(TaintSource(
            loc=loc,
            var=PVar(target),
            kind=kind,
            description=spec.description,
        ))
        return instrs

    def _translate_parameters(self, node: TSNode) -> List[Tuple[PVar, Typ]]:
        """Translate function parameters"""
        params = []
        for child in node.children:
            if child.type == "identifier":
                param_name = self._get_text(child)
                params.append((PVar(param_name), Typ.unknown_type()))

            elif child.type == "typed_parameter":
                # tree-sitter-python gives typed_parameter no `name` field: the
                # name is its first child -- an identifier, or a *args / **kwargs
                # splat pattern (`*args: str`). Dropping it lost every annotated
                # parameter, so FastAPI handlers had no taint sources at all.
                first = child.children[0] if child.children else None
                if first is not None and first.type == "identifier":
                    params.append((PVar(self._get_text(first)), Typ.unknown_type()))
                elif first is not None and first.type in ("list_splat_pattern",
                                                          "dictionary_splat_pattern"):
                    params.extend(self._translate_parameters(child))

            elif child.type == "default_parameter":
                name_node = child.child_by_field_name("name")
                if name_node:
                    param_name = self._get_text(name_node)
                    params.append((PVar(param_name), Typ.unknown_type()))

            elif child.type == "typed_default_parameter":
                name_node = child.child_by_field_name("name")
                if name_node:
                    param_name = self._get_text(name_node)
                    params.append((PVar(param_name), Typ.unknown_type()))

            elif child.type == "list_splat_pattern":
                # *args
                for c in child.children:
                    if c.type == "identifier":
                        param_name = self._get_text(c)
                        params.append((PVar(param_name), Typ.list_of(Typ.unknown_type())))

            elif child.type == "dictionary_splat_pattern":
                # **kwargs
                for c in child.children:
                    if c.type == "identifier":
                        param_name = self._get_text(c)
                        params.append((PVar(param_name), Typ.dict_of(Typ.string_type(), Typ.unknown_type())))

        return params

    def _param_type_texts(self, params_node: TSNode) -> Dict[str, str]:
        """Parameter name -> annotation as written (`Request`, `fastapi.Request`);
        `Optional[X]` / `X | None` / a quoted forward reference yield `X`."""
        out: Dict[str, str] = {}
        for child in params_node.children:
            if child.type not in ("typed_parameter", "typed_default_parameter"):
                continue
            if child.type == "typed_parameter":
                first = child.children[0] if child.children else None
                name = self._get_text(first) if first is not None and first.type == "identifier" else None
            else:
                nm = child.child_by_field_name("name")
                name = self._get_text(nm) if nm is not None else None
            tnode = child.child_by_field_name("type")
            if not name or tnode is None:
                continue
            text = self._get_text(tnode).strip().strip("'\"")
            m = re.match(r"(?:typing\.)?Optional\[(.+)\]$", text)
            if m:
                text = m.group(1)
            text = text.split("|")[0].strip()
            if text and text != "None":
                out[name] = text
        return out

    def _translate_lambda(self, name: str, node: TSNode) -> None:
        """`run = lambda c: os.system(c)`: the lambda is a procedure named after the variable, so
        `run(q)` resolves to it like a `def` (its body is a `return` of its expression)."""
        program = getattr(self, "_program_ref", None)
        body = node.child_by_field_name("body")
        if program is None or body is None:
            return
        saved = (self._current_proc, self._current_node, self._node_counter, self._saw_yield)
        if saved[0] is not None and saved[0].name != "<module>":
            self._nested_in[(node.start_byte, node.end_byte)] = saved[0]
        try:
            params_node = node.child_by_field_name("parameters")
            proc = Procedure(name=name, params=self._translate_parameters(params_node) if params_node else [],
                             ret_type=Typ.unknown_type(), loc=self._get_location(node))
            proc.span = (node.start_byte, node.end_byte)
            proc.end_line = node.end_point[0] + 1
            self._current_proc, self._node_counter = proc, 0
            entry = proc.new_node(NodeKind.ENTRY)
            proc.add_node(entry)
            proc.entry_node = entry.id
            self._current_node = entry
            self._translate_return(node, value=self._unwrap_await(body))
            exit_node = proc.new_node(NodeKind.EXIT)
            proc.add_node(exit_node)
            proc.exit_node = exit_node.id
            if self._current_node is not None:
                proc.connect(self._current_node.id, exit_node.id)
            program.add_procedure(proc)
        finally:
            self._current_proc, self._current_node, self._node_counter, self._saw_yield = saved

    def _translate_nested_function(self, node: TSNode, program: Program) -> None:
        """Translate a function defined inside another function's body.

        `_translate_function` retargets the builder at the new procedure and does
        not put it back, so without this the enclosing function's remaining
        statements land in the nested procedure's CFG: the outer body is lost and
        the inner one gains code it never contained.
        """
        saved_proc = self._current_proc
        saved_node = self._current_node
        saved_counter = self._node_counter
        if saved_proc is not None:
            self._nested_in[(node.start_byte, node.end_byte)] = saved_proc
        try:
            proc = self._translate_function(node)
            if proc:
                program.add_procedure(proc)
        finally:
            self._current_proc = saved_proc
            self._current_node = saved_node
            self._node_counter = saved_counter

    def _translate_block(self, node: TSNode, program: Program = None) -> None:
        """Translate a block of statements"""
        for child in node.children:
            # Handle nested function definitions
            if child.type == "function_definition":
                if program:
                    self._translate_nested_function(child, program)
            elif child.type == "decorated_definition":
                # Handle decorated nested functions
                if program:
                    for c in child.children:
                        if c.type == "function_definition":
                            self._translate_nested_function(c, program)
                            break
            else:
                self._translate_statement(child)

    # A chat message whose role sets the model's instructions, in the role/content shape the
    # OpenAI chat format made common (OpenAI, Azure, Mistral, LiteLLM, Ollama...): lowered as a
    # call constructing a system message, like LangChain's `SystemMessage(content)`, so a pack can
    # make its content a prompt sink. A dict is otherwise lowered as `null`.
    SYSTEM_MESSAGE_CALL = "<chat-system-message>"
    _SYSTEM_ROLES = frozenset({"system", "developer"})

    def _system_message_instrs(self, stmt: TSNode) -> List[Instr]:
        out: List[Instr] = []
        stack = [stmt]
        while stack:
            n = stack.pop()
            if n.type in ("function_definition", "lambda", "class_definition"):
                continue
            if n.type == "dictionary":
                role = content = None
                for pair in n.named_children:
                    if pair.type != "pair":
                        continue
                    k, v = pair.child_by_field_name("key"), pair.child_by_field_name("value")
                    if k is None or v is None or k.type != "string" or self._get_string_content(k) not in ("role", "content"):
                        continue
                    if self._get_string_content(k) == "role":
                        plain = v.type == "string" and not any(c.type == "interpolation" for c in v.named_children)
                        role = self._get_string_content(v) if plain else None
                    else:
                        content = v
                if role in self._SYSTEM_ROLES and content is not None:
                    loc = self._get_location(content)
                    out.append(Call(loc=loc, ret=None, func=ExpConst.string(self.SYSTEM_MESSAGE_CALL),
                                    args=[(self._translate_expression(content), Typ.unknown_type())]))
            stack.extend(reversed(n.children))
        return out

    def _translate_statement(self, node: TSNode) -> None:
        """Translate a single statement"""
        if node.type in ("expression_statement", "assignment", "augmented_assignment", "return_statement"):
            self._add_instrs(self._system_message_instrs(node))
            self._add_instrs(_credential_sinks.python_sinks(self, node))   # SQL storing a credential
        if node.type == "expression_statement" and node.named_children \
                and node.named_children[0].type == "yield":
            self._translate_yield(node.named_children[0])

        elif node.type == "expression_statement":
            self._translate_expression_statement(node)

        elif node.type == "assignment":
            self._translate_assignment(node)

        elif node.type == "augmented_assignment":
            self._translate_augmented_assignment(node)

        elif node.type == "return_statement":
            self._translate_return(node)

        elif node.type == "if_statement":
            self._translate_if(node)

        elif node.type == "while_statement":
            self._translate_while(node)

        elif node.type == "for_statement":
            self._translate_for(node)

        elif node.type == "try_statement":
            self._translate_try(node)

        elif node.type == "with_statement":
            self._translate_with(node)

        elif node.type == "match_statement":
            self._translate_match(node)

        elif node.type == "raise_statement":
            # `raise falcon.HTTPFound(url)` / `raise web.HTTPFound(url)`: the exception
            # constructor is a call (redirects and error responses are raised).
            for child in node.named_children:
                child = self._unwrap_await(child)
                if child.type == "call":
                    self._add_instrs(self._translate_call_expr(child))
                    break
            # A raise ends the path. Inside a `try` the handlers are branches of their own
            # (`_translate_try`), entered from before and after the body, so this ends only
            # the body's path.
            self._add_instr(Return(loc=self._get_location(node), value=None))

        elif node.type == "pass_statement":
            pass  # No SIL needed

        elif node.type == "break_statement":
            pass  # Handled by loop structure

        elif node.type == "continue_statement":
            pass  # Handled by loop structure

    def _aggregate_parts(self, node: TSNode) -> Optional[List[Exp]]:
        """The element expressions of a tuple/list/set literal, or the values (and
        `**` splats) of a dict literal; None for anything else."""
        if node.type == "parenthesized_expression" and node.named_children:
            return self._aggregate_parts(node.named_children[0])
        if node.type in ("tuple", "list", "set"):
            return [self._translate_expression(c) for c in node.named_children
                    if c.type != "comment"]
        if node.type == "dictionary":
            parts: List[Exp] = []
            for c in node.named_children:
                if c.type == "pair":
                    value = c.child_by_field_name("value")
                    if value is not None:
                        parts.append(self._translate_expression(value))
                elif c.type == "dictionary_splat" and c.named_children:
                    parts.append(self._translate_expression(c.named_children[0]))
            return parts
        return None

    @staticmethod
    def _unwrap_await(node: TSNode) -> TSNode:
        """`await f(x)` is the call `f(x)` for lowering: the awaited value is the
        call's result. Without this a statement `await cur.execute(q)` produced
        no call at all, so sinks in aiohttp / FastAPI / async SQLAlchemy code
        were invisible, and `x = await src()` attached no source to `x`."""
        while node is not None and node.type == "await" and node.named_children:
            node = node.named_children[-1]
        return node

    def _translate_expression_statement(self, node: TSNode) -> None:
        """Translate expression statement (usually a call or assignment)"""
        for child in node.children:
            child = self._unwrap_await(child)
            if child.is_named and child.type not in ("assignment", "augmented_assignment", "lambda"):
                self._hoist_conditionals_in(child, self._get_location(child))
            if child.type == "call" and self._literal_setattr(child):
                pass                                    # lowered as the attribute write

            elif child.type == "call":
                instrs = self._translate_call_expr(child)
                self._add_instrs(instrs)

            elif child.type == "assignment":
                # Assignment wrapped in expression_statement
                self._translate_assignment(child)

            elif child.type == "augmented_assignment":
                # Augmented assignment wrapped in expression_statement
                self._translate_augmented_assignment(child)

            elif child.type == "string":
                # Docstring - skip
                pass

            elif child.is_named and child.type not in ("comment", "ellipsis", "identifier", "lambda"):
                # `debug or os.system(cmd)`, `[run(c) for c in cmds]`: the expression's value is
                # unused but its calls still run (such statements used to be dropped entirely)
                self._add_instrs(self._calls_with_bindings(child, self._get_location(child)))

    def _literal_setattr(self, node: TSNode) -> bool:
        """`setattr(obj, "name", value)` with the builtin setattr and a literal name is the write
        `obj.name = value`. With a computed name the object's attributes are no longer known one
        by one (`dynamic_attr_heads`), and the call keeps its ordinary lowering."""
        func = node.child_by_field_name("function")
        if func is None or func.type != "identifier" or self._get_text(func) != "setattr" \
                or "setattr" in self._imports.names or "setattr" in self._file_bound:
            return False
        args_node = node.child_by_field_name("arguments")
        args = [c for c in (args_node.named_children if args_node else []) if c.type != "comment"]
        if len(args) != 3 or any(a.type in ("keyword_argument", "list_splat", "dictionary_splat") for a in args) \
                or args[0].type not in ("identifier", "attribute"):
            return False
        owner = self._get_text(args[0])
        name = self._translate_expression(args[1])
        if not (isinstance(name, ExpConst) and isinstance(name.value, str) and name.value.isidentifier()):
            self._dynamic_attr_heads.add(owner.split(".", 1)[0])
            return False
        loc = self._get_location(node)
        self._add_instrs(self._extract_all_calls_from_node(args[2], loc))
        self._add_instr(Assign(loc=loc, id=PVar(f"{owner}.{name.value}"),
                               exp=self._translate_expression(args[2])))
        return True

    def _translate_assignment(self, node: TSNode) -> None:
        """Translate assignment: target = value"""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")

        if not left or not right:
            return

        loc = self._get_location(node)
        if right.type == "assignment":
            self._translate_chained_assignment(left, right, loc)
            return
        right = self._unwrap_await(right)
        if left.type in self._TARGET_PATTERNS:
            self._translate_destructuring(left, right, loc)
            return
        if right.type == "lambda" and left.type == "identifier":
            self._translate_lambda(self._get_text(left), right)

        # Check for subscript assignment: target[key] = value
        # This handles patterns like session['userid'] = bar (CWE-501)
        if left.type == "subscript":
            self._translate_subscript_assignment(left, right, loc)
            return

        self._assign_value(self._get_text(left), right, loc)

    def _translate_chained_assignment(self, left: TSNode, right: TSNode, loc: Location) -> None:
        """`a = b = value`: Python evaluates the value once and binds it to every target, left to
        right. Lowered as `__chain_N = value` and one write per target, so each target gets the
        value's taint and origin (the inner assignment used to be bound as its source text)."""
        targets = [left]
        while right is not None and right.type == "assignment":
            targets.append(right.child_by_field_name("left"))
            right = right.child_by_field_name("right")
        if right is None or any(t is None for t in targets):
            return
        temp = f"__chain_{self._ident_counter}"
        self._ident_counter += 1
        self._assign_value(temp, self._unwrap_await(right), loc)
        for target in targets:
            self._bind_target(target, ExpVar(PVar(temp)), loc)

    _TARGET_PATTERNS = ("pattern_list", "tuple_pattern", "list_pattern")

    def _translate_destructuring(self, left: TSNode, right: TSNode, loc: Location) -> None:
        """`a, b = x, y`: each target its own element when the right-hand side is written out
        with the same number of elements (all evaluated first, so `a, b = b, a` swaps); else
        (`a, b = pair()`, a starred target) every target holds the whole value, as an element of
        an unknown sequence. The targets used to be bound as one variable named by their text."""
        targets = [t for t in left.named_children if t.type != "comment"]
        values = [v for v in right.named_children if v.type != "comment"] \
            if right.type in ("expression_list", "tuple", "list") else None
        if values is not None and len(values) == len(targets) \
                and not any(n.type in ("list_splat_pattern", "list_splat") for n in targets + values):
            temps = []
            for v in values:
                temp = f"__unpack_{self._ident_counter}"
                self._ident_counter += 1
                self._assign_value(temp, self._unwrap_await(v), loc)
                temps.append(temp)
            for target, temp in zip(targets, temps):
                self._bind_target(target, ExpVar(PVar(temp)), loc)
            return
        temp = f"__unpack_{self._ident_counter}"
        self._ident_counter += 1
        self._assign_value(temp, right, loc)
        self._bind_target(left, ExpVar(PVar(temp)), loc)

    def _bind_target(self, target: TSNode, value: Exp, loc: Location) -> None:
        """Write `value` to an assignment target: a name or attribute, a subscript (through
        `__setitem__`), or every name of a nested pattern."""
        if target.type in self._TARGET_PATTERNS or target.type in ("parenthesized_expression",
                                                                   "list_splat_pattern"):
            for t in target.named_children:
                self._bind_target(t, value, loc)
        elif target.type == "subscript":
            self._translate_subscript_assignment(target, None, loc, value_exp=value)
        elif target.type in ("identifier", "attribute"):
            self._add_instr(Assign(loc=loc, id=PVar(self._get_text(target)), exp=value))
        elif target.type != "comment":
            key = "target:" + target.type                 # recorded like an unlowered expression
            self._unlowered[key] = self._unlowered.get(key, 0) + 1

    def _literal_getattr(self, node: Optional[TSNode]) -> Optional[Exp]:
        """`getattr(obj, "name")` with the builtin getattr is `obj.name`; with a literal default
        it is `obj.name` or a constant, which carries nothing. A computed name, keyword or splat
        arguments, or a default that is itself a value keep the call's ordinary lowering."""
        if node is None or node.type != "call":
            return None
        func = node.child_by_field_name("function")
        if func is None or func.type != "identifier" or self._get_text(func) != "getattr" \
                or "getattr" in self._imports.names or "getattr" in self._file_bound:
            return None
        args_node = node.child_by_field_name("arguments")
        args = [c for c in (args_node.named_children if args_node else []) if c.type != "comment"]
        if len(args) not in (2, 3) or any(a.type in ("keyword_argument", "list_splat", "dictionary_splat")
                                         for a in args):
            return None
        name = self._translate_expression(args[1])
        if not (isinstance(name, ExpConst) and isinstance(name.value, str) and name.value.isidentifier()):
            return None
        if len(args) == 3 and not isinstance(self._translate_expression(args[2]), ExpConst):
            return None
        return ExpFieldAccess(self._translate_expression(args[0]), name.value)

    def _assign_value(self, target_name: str, right: TSNode, loc: Location) -> None:
        """Lower `target_name = right` for every kind of right-hand side."""
        if right.type != "conditional_expression":
            self._hoist_conditionals_in(right, loc)
        if right.type == "conditional_expression":
            # `x = a if c else b`: a branch, so the condition's guard holds on its own arm
            self._add_instr(Assign(loc=loc, id=PVar(target_name), exp=self._hoist_conditional(right, loc)))
            return
        if right.type == "call" and self._is_const_table_lookup(right):
            self._add_instr(Assign(loc=loc, id=PVar(target_name), exp=ExpConst.null()))

        elif right.type == "call":
            # x = func(...)
            instrs = self._translate_call_assignment(target_name, right, loc)
            self._add_instrs(instrs)

        elif right.type == "string" or right.type == "concatenated_string":
            # x = "literal" or x = "a" "b"
            exp = self._translate_expression(right)
            self._add_instr(Assign(
                loc=loc,
                id=PVar(target_name),
                exp=exp
            ))

        elif right.type == "subscript":
            # x = request.args["id"] / request.json["id"] / headers["Authorization"]
            # A subscript on a known request-data source is lowered to a
            # `.__getitem__` call so the source spec (and its credential-
            # provenance refinement) applies -- otherwise subscript reads of
            # attacker input are silently untainted (recall gap).
            instrs = self._translate_subscript_source_assignment(target_name, right, loc)
            if instrs is not None:
                self._add_instrs(instrs)
            else:
                nested_call_instrs = self._extract_all_calls_from_node(right, loc)
                self._add_instrs(nested_call_instrs)
                exp = self._translate_expression(right)
                self._add_instr(Assign(loc=loc, id=PVar(target_name), exp=exp))

        elif right.type == "attribute" and self._attribute_source_instrs(target_name, right, loc):
            pass

        elif right.type == "formatted_string" or right.type == "f_string":
            # x = f"..."
            instrs = self._translate_fstring_assignment(target_name, right, loc)
            self._add_instrs(instrs)

        elif right.type == "binary_operator":
            # x = a + b
            # First, extract all nested calls to generate Call instructions
            nested_call_instrs = self._extract_all_calls_from_node(right, loc)
            self._add_instrs(nested_call_instrs)

            exp = self._translate_expression(right)
            self._add_instr(Assign(
                loc=loc,
                id=PVar(target_name),
                exp=exp
            ))

            # Check for string concatenation taint propagation
            self._check_concat_taint(target_name, right, loc)

        else:
            # General case
            # First, extract all nested calls to generate Call instructions
            # This enables detection of usage-based sinks (like weak random) in nested expressions
            nested_call_instrs = self._extract_all_calls_from_node(right, loc)
            self._add_instrs(nested_call_instrs)

            exp = self._translate_expression(right)
            self._add_instr(Assign(
                loc=loc,
                id=PVar(target_name),
                exp=exp
            ))
            if right.type == "dictionary" and "." not in target_name:
                self._store_dict_pairs(target_name, right, loc)

    def _store_dict_pairs(self, target_name: str, node: TSNode, loc: Location) -> None:
        """`d = {"a": v, k: w}` stores each pair as `d[key] = value` would, so a read by a literal
        key gets that key's value (`d["a"]`, `d.get("a")`) and `d` as a whole carries them all."""
        for pair in node.named_children:
            if pair.type != "pair":
                continue
            key, value = pair.child_by_field_name("key"), pair.child_by_field_name("value")
            if key is None or value is None:
                continue
            self._add_instr(Call(loc=loc, ret=None, func=ExpConst.string(f"{target_name}.__setitem__"),
                                 args=[(self._translate_expression(key), Typ.unknown_type()),
                                       (self._translate_expression(value), Typ.unknown_type())]))

    def _translate_subscript_assignment(
        self,
        subscript_node: TSNode,
        value_node: Optional[TSNode],
        loc: Location,
        value_exp: Optional[Exp] = None,
    ) -> None:
        """
        Translate subscript assignment: target[key] = value

        Converts to synthetic __setitem__ call for taint tracking.
        This handles patterns like:
        - session['userid'] = bar  (CWE-501 Trust Boundary)
        - dict['key'] = value
        """
        # Get the target (e.g., 'session' from 'session['userid']')
        target = subscript_node.child_by_field_name("value")
        key = subscript_node.child_by_field_name("subscript")

        if not target or not key:
            return

        target_name = self._get_text(target)
        key_exp = self._translate_expression(key)
        if value_exp is None:                 # else already lowered (a chained assignment's value)
            # `ctx["banner"] = mark_safe(user)`: the calls in the stored value still happen
            self._add_instrs(self._extract_all_calls_from_node(value_node, loc))
            value_exp = self._translate_expression(value_node)

        # Generate synthetic __setitem__ call: target.__setitem__(key, value)
        # This allows our spec system to detect trust boundary violations
        func_name = f"{target_name}.__setitem__"

        call_instr = Call(
            loc=loc,
            ret=None,  # __setitem__ returns None
            func=ExpConst.string(func_name),
            args=[
                (key_exp, Typ.unknown_type()),
                (value_exp, Typ.unknown_type())
            ]
        )
        self._add_instr(call_instr)

        # Also add a simple call with just the target name for broader spec matching
        # e.g., "session" spec can match session['key'] = value
        if '.' not in target_name:
            simple_call = Call(
                loc=loc,
                ret=None,
                func=ExpConst.string(target_name),
                args=[
                    (key_exp, Typ.unknown_type()),
                    (value_exp, Typ.unknown_type())
                ]
            )
            self._add_instr(simple_call)

    def _translate_call_assignment(
        self,
        target: str,
        call_node: TSNode,
        loc: Location
    ) -> List[Instr]:
        """Translate: target = func(args)"""
        instrs = []
        if self._is_const_table_lookup(call_node):             # `TABLE.get(key, default)`
            return [Assign(loc=loc, id=PVar(target), exp=ExpConst.null())]
        if call_node.id in self._key_nodes:                    # `names = sorted(d)`: the dict's keys
            return [Assign(loc=loc, id=PVar(target), exp=ExpConst.string(""))]
        read = self._literal_getattr(call_node)
        if read is not None:                                   # `getattr(g, "_database", None)` reads g._database
            return self._extract_all_calls_from_node(call_node.child_by_field_name("arguments"), loc) \
                + [Assign(loc=loc, id=PVar(target), exp=read)]

        # Check for method chain: obj.method1().method2()
        # The "function" field will be an "attribute" whose object is a "call"
        func_node = call_node.child_by_field_name("function")
        inner_call = None

        getitem_name = None
        if func_node and func_node.type == "attribute":
            # Check if the attribute's object is a call (method chain)
            obj_node = func_node.child_by_field_name("object")
            if obj_node and obj_node.type == "call":
                inner_call = obj_node
            else:
                getitem_name = self._subscript_getitem_name(obj_node)

        if getitem_name is not None:
            # `t = engines["django"].from_string(x)`: type the indexed value through value-types.
            func_name = f"{getitem_name}.{self._get_text(func_node.child_by_field_name('attribute'))}"
        elif inner_call:
            # Method chain - expand the inner call first
            inner_instrs, inner_var = self._expand_nested_call(inner_call, loc)
            instrs.extend(inner_instrs)

            # Get the method name from the attribute
            attr_name = func_node.child_by_field_name("attribute")
            if attr_name:
                method_name = self._get_text(attr_name)
                # Create method call name like "var.method"
                func_name = f"{inner_var}.{method_name}"
                ctor = self._written_receiver(inner_call)
                if ctor is not None:
                    # `Repo(session).search(q)`, `super().save(x)`: keep the written form so the
                    # project index can resolve the method on the constructed class or the parent
                    # (a `__nested` temporary carries no class evidence).
                    func_name = f"{ctor}.{method_name}"
            else:
                func_name = self._get_call_name(call_node)
        elif func_node and func_node.type == "call":
            # Direct function call that is another call (rare but possible)
            inner_instrs, inner_var = self._expand_nested_call(func_node, loc)
            instrs.extend(inner_instrs)
            func_name = inner_var  # The result of the call IS the function
        else:
            func_name = self._get_call_name(call_node)

        args = self._get_call_args(call_node)

        # Handle nested calls in arguments - expand them first
        args_exp = []
        for i, arg in enumerate(args):
            if arg.type == "conditional_expression":     # a branch: its guard holds on its arm
                args_exp.append((self._hoist_conditional(arg, loc), Typ.unknown_type()))
                continue
            if arg.type == "call":
                # Nested call - expand it first
                nested_instrs, nested_var = self._expand_nested_call(arg, loc)
                instrs.extend(nested_instrs)
                args_exp.append((ExpVar(PVar(nested_var)), Typ.unknown_type()))
            else:
                hoisted = self._hoist_subscript_source(arg, loc)
                if hoisted is not None:
                    instrs.extend(hoisted[0])
                    args_exp.append((hoisted[1], Typ.unknown_type()))
                    continue
                instrs.extend(self._lost_call_instrs(arg, loc))
                args_exp.append((self._translate_expression(arg), Typ.unknown_type()))

        # Create return identifier
        ret_id = self._new_ident(target)

        # Build Call instruction
        call_instr = Call(
            loc=loc,
            ret=(ret_id, Typ.unknown_type()),
            func=ExpConst.string(func_name),
            args=args_exp,
            kwarg_names=self._kwarg_names(call_node),
            dict_kwargs=self._dict_kwargs(call_node),
            **self._literal_fields(call_node)
        )
        instrs.append(call_instr)

        # Assign to target
        instrs.append(Assign(
            loc=loc,
            id=PVar(target),
            exp=ExpVar(ret_id)
        ))

        # Check if this is a taint source
        spec = self._spec(func_name)
        if spec and spec.is_taint_source():
            kind = TaintKind(spec.is_source) if spec.is_source in [t.value for t in TaintKind] else TaintKind.USER_INPUT
            instrs.append(TaintSource(
                loc=loc,
                var=PVar(target),
                kind=kind,
                description=spec.description
            ))

        # Check if this is a sink (unusual but possible)
        if spec and spec.is_taint_sink() and spec.is_sink != "resource_select":
            # A resource_select is owned by the Call path (_exec_call), which sees the whole
            # call -- the USER_INPUT selector AND any identity scoping (`user=request.user`) and
            # post-hoc ownership guard. A per-arg TaintSink here would lose that context and
            # double-report a scoped selection as IDOR; skip it (symmetric with `objects.get`).
            kind = resolve_sink_kind(spec.is_sink)
            for arg_idx in spec.sink_args:
                if arg_idx < len(args_exp):
                    instrs.append(TaintSink(
                        loc=loc,
                        exp=args_exp[arg_idx][0],
                        kind=kind,
                        description=spec.description
                    ))

        return instrs

    def _written_receiver(self, call_node: TSNode) -> Optional[str]:
        """A receiver call kept as written in the method's name, because the project resolves the
        method through it: `Repo(session)` (the constructed class) or `super()` (the parent)."""
        fn = call_node.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and self._get_text(fn) == "super" \
                and "super" not in self._file_bound:
            return "super()"
        return self._constructor_text(call_node)

    def _constructor_text(self, call_node: TSNode) -> Optional[str]:
        """`Repo(session)` as written when it looks like a class construction (a plain or
        dotted name whose last segment is capitalised); None otherwise."""
        fn = call_node.child_by_field_name("function")
        if fn is None or fn.type not in ("identifier", "attribute"):
            return None
        name = self._get_text(fn)
        if not re.fullmatch(r"[A-Za-z_][\w.]*", name) or not name.rsplit(".", 1)[-1][:1].isupper():
            return None
        return f"{name}({self._get_text(call_node.child_by_field_name('arguments'))[1:-1]})"

    def _hoist_subscript_source(self, arg: TSNode, loc: Location) -> Optional[Tuple[List[Instr], Exp]]:
        """A call argument that reads a request container by subscript (`Job(request.form["n"])`,
        `render(request.args["q"])`): lower it to `tmp = request.form.__getitem__("n")` so the source
        spec applies and the call's argument (and so its result) carries the data."""
        if arg.type != "subscript":
            return None
        temp = f"__subscript_{self._ident_counter}"
        self._ident_counter += 1
        instrs = self._translate_subscript_source_assignment(temp, arg, loc)
        if instrs is None:
            return None
        return instrs, ExpVar(PVar(temp))

    def _expand_nested_call(self, call_node: TSNode, loc: Location) -> Tuple[List[Instr], str]:
        """Expand a nested call and return (instructions, result_var_name)"""
        # Generate a temp variable for the result
        temp_var = f"__nested_{self._ident_counter}"
        self._ident_counter += 1

        # Translate the nested call as an assignment
        nested_instrs = self._translate_call_assignment(temp_var, call_node, loc)

        return nested_instrs, temp_var

    def _extract_all_calls_from_node(self, node: TSNode, loc: Location) -> List[Instr]:
        """
        Walk a tree-sitter node and extract all call nodes as Call instructions.
        This is used to detect usage-based sinks (like weak random) in nested expressions.
        Returns list of Call instructions for all calls found.
        """
        instrs = []

        def walk(n: TSNode):
            if n is None:
                return
            if n.type == "named_expression":
                # `if (v := q):` binds v where the expression runs, after its value's calls
                value, name = n.child_by_field_name("value"), n.child_by_field_name("name")
                walk(value)
                if name is not None and value is not None:
                    instrs.append(Assign(loc=self._get_location(n), id=PVar(self._get_text(name)),
                                         exp=self._translate_expression(value)))
                return
            if n.type == "call":
                # Generate Call instruction for this call
                func_name = self._get_call_name(n)
                args = self._get_call_args(n)
                args_exp = [(self._translate_expression(a), Typ.unknown_type()) for a in args]

                # Create a Call instruction (result discarded for detection purposes)
                call_instr = Call(
                    loc=self._get_location(n),
                    ret=None,
                    func=ExpConst.string(func_name),
                    args=args_exp,
                    kwarg_names=self._kwarg_names(n),
                    dict_kwargs=self._dict_kwargs(n),
                    **self._literal_fields(n)
                )
                instrs.append(call_instr)

                # Also recurse into the call's function and arguments to find nested calls
                func = n.child_by_field_name("function")
                if func:
                    walk(func)
                args_node = n.child_by_field_name("arguments")
                if args_node:
                    for child in args_node.children:
                        walk(child)
            else:
                # Recurse into children
                for child in n.children:
                    walk(child)

        walk(node)
        return instrs

    # Argument shapes whose lowering keeps no call (a dict is `null`, a list its
    # first element, a comprehension / ternary / splat its first part), so a call
    # inside them -- `jsonify({"rows": find(q)})`, `render(r, "t", {"x": f(v)})` --
    # was never executed: its callee's sinks were unreachable and no entry taint
    # was recorded for it.
    _CALL_LOSING_ARGS = frozenset({
        "dictionary", "list", "tuple", "set", "list_comprehension", "set_comprehension",
        "dictionary_comprehension", "generator_expression", "conditional_expression",
        "list_splat", "dictionary_splat", "parenthesized_expression"})

    def _lost_call_instrs(self, arg: TSNode, loc: Location) -> List[Instr]:
        """Call instructions for the calls inside an argument whose own lowering drops
        them. The argument's value is unchanged: only the calls are made visible."""
        if arg.type not in self._CALL_LOSING_ARGS:
            return []
        return self._calls_with_bindings(arg, loc)

    def _calls_with_bindings(self, arg: TSNode, loc: Location) -> List[Instr]:
        """The calls written inside `arg`, after binding each comprehension variable to an
        element of what it iterates."""
        binds: List[Instr] = []
        stack = [arg]
        while stack:                      # `[f(x) for x in items]`: x is an element of items
            n = stack.pop()
            if n.type == "for_in_clause":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                names = ([left] if left is not None and left.type == "identifier" else
                         [c for c in (left.named_children if left is not None else ()) if c.type == "identifier"])
                if right is not None:
                    elem = ExpCall(ExpConst.string("next"), [self._translate_expression(right)])
                    binds += [Assign(loc=loc, id=PVar(self._get_text(nm)), exp=elem) for nm in names]
            stack.extend(n.children)
        return binds + self._extract_all_calls_from_node(arg, loc)

    def _translate_call_expr(self, call_node: TSNode) -> List[Instr]:
        """Translate standalone call: func(args)"""
        instrs = []
        loc = self._get_location(call_node)

        func_name = self._get_call_name(call_node)
        func_node = call_node.child_by_field_name("function")
        receiver = func_node.child_by_field_name("object") \
            if func_node is not None and func_node.type == "attribute" else None
        getitem = self._subscript_getitem_name(receiver)
        if getitem is not None:
            # `engines["django"].from_string(x)`: the subscript is written as `.__getitem__` so the
            # indexed value is typed through value-types (Django template backend compilation).
            func_name = f"{getitem}.{self._get_text(func_node.child_by_field_name('attribute'))}"
        elif receiver is not None and receiver.type == "call" and self._written_receiver(receiver) != "super()":
            # `get_db().execute(q)` / `conn.cursor().execute(q)` as a statement: the receiver call
            # runs first and the method is called on its result, as on an assignment's right-hand
            # side. Named `get_db().execute` as one call, the receiver's type and the inner call
            # itself were lost. (`super().m(x)` stays as written: the project resolves the parent.)
            inner_instrs, inner_var = self._expand_nested_call(receiver, loc)
            instrs.extend(inner_instrs)
            method = self._get_text(func_node.child_by_field_name("attribute"))
            ctor = self._written_receiver(receiver)
            func_name = f"{ctor}.{method}" if ctor is not None else f"{inner_var}.{method}"
        args = self._get_call_args(call_node)
        args_exp = []
        for a in args:
            if a.type == "conditional_expression":       # a branch: its guard holds on its arm
                args_exp.append((self._hoist_conditional(a, loc), Typ.unknown_type()))
                continue
            hoisted = self._hoist_subscript_source(a, loc)
            if hoisted is not None:
                instrs.extend(hoisted[0])
                args_exp.append((hoisted[1], Typ.unknown_type()))
            else:
                args_exp.append((self._translate_expression(a), Typ.unknown_type()))
        for a in args:
            if a.type != "conditional_expression":
                instrs.extend(self._lost_call_instrs(a, loc))

        # Build Call instruction (no return)
        call_instr = Call(
            loc=loc,
            ret=None,
            func=ExpConst.string(func_name),
            args=args_exp,
            kwarg_names=self._kwarg_names(call_node),
            dict_kwargs=self._dict_kwargs(call_node),
            **self._literal_fields(call_node)
        )
        instrs.append(call_instr)

        # Check if this is a sink
        spec = self._spec(func_name)
        if spec and spec.is_taint_sink():
            kind = resolve_sink_kind(spec.is_sink)
            for arg_idx in spec.sink_args:
                if arg_idx < len(args):
                    arg_exp = args_exp[arg_idx][0]          # as lowered (a hoisted conditional's value)
                    instrs.append(TaintSink(
                        loc=loc,
                        exp=arg_exp,
                        kind=kind,
                        description=spec.description,
                        arg_index=arg_idx
                    ))

        return instrs

    def _translate_fstring_assignment(
        self,
        target: str,
        fstring_node: TSNode,
        loc: Location
    ) -> List[Instr]:
        """Translate f-string assignment"""
        instrs = []

        # Extract parts of f-string
        parts = self._extract_fstring_parts(fstring_node)

        if parts:
            # Create string concatenation expression
            concat_exp = ExpStringConcat(parts)

            instrs.append(Assign(
                loc=loc,
                id=PVar(target),
                exp=concat_exp
            ))
        else:
            # Empty or unparseable f-string
            instrs.append(Assign(
                loc=loc,
                id=PVar(target),
                exp=ExpConst.string("")
            ))

        return instrs

    def _extract_fstring_parts(self, node: TSNode) -> List[Exp]:
        """Extract parts from f-string"""
        parts = []

        def walk(n: TSNode):
            if n.type == "string_content":
                # Literal string content between interpolations
                text = self._get_text(n)
                if text:
                    parts.append(ExpConst.string(text))

            elif n.type == "interpolation":
                # {expr} inside f-string
                for child in n.children:
                    if child.type not in ("{", "}", ":", "format_specifier"):
                        exp = self._translate_expression(child)
                        parts.append(exp)

            elif n.type in ("string_start", "string_end"):
                # Skip f-string delimiters
                pass

            elif n.type == "string" or n.type == "formatted_string" or n.type == "f_string":
                # Walk children of string node
                for child in n.children:
                    walk(child)

            else:
                # For other nodes, recurse into children
                for child in n.children:
                    walk(child)

        walk(node)
        return parts

    def _translate_augmented_assignment(self, node: TSNode) -> None:
        """Translate augmented assignment: x += y"""
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        op_node = node.child_by_field_name("operator")

        if not left or not right:
            return

        target_name = self._get_text(left)
        loc = self._get_location(node)

        # Get operator (+=, -=, *=, etc.)
        op = self._get_text(op_node) if op_node else "+="
        bin_op = op[:-1] if op.endswith("=") else "+"
        if left.type in ("subscript", "attribute"):
            # `d["k"] += q` / `self.buf += q`: read the target, combine, write it back
            self._add_instrs(self._extract_all_calls_from_node(right, loc))
            combined = ExpBinOp(bin_op, self._translate_expression(left), self._translate_expression(right))
            if left.type == "subscript":
                self._translate_subscript_assignment(left, None, loc, value_exp=combined)
            else:
                self._add_instr(Assign(loc=loc, id=PVar(target_name), exp=combined))
            return

        # Translate as: target = target op value
        left_exp = ExpVar(PVar(target_name))
        right_exp = self._translate_expression(right)
        combined = ExpBinOp(bin_op, left_exp, right_exp)

        self._add_instr(Assign(
            loc=loc,
            id=PVar(target_name),
            exp=combined
        ))

        # Check for string concatenation (+=)
        if bin_op == "+":
            self._check_concat_taint(target_name, right, loc)

    def _translate_yield(self, node: TSNode) -> None:
        """`yield v` / `yield from it`: a generator hands its caller everything it yields, so the
        values accumulate in `__yield` and the function's end returns it (a caller iterating the
        generator, or `next(gen())`, sees the yielded data). Unlike `return`, it ends no path."""
        loc = self._get_location(node)
        value_node = next((c for c in node.named_children), None)
        if value_node is None:
            return
        value_node = self._unwrap_await(value_node)
        nested = self._extract_all_calls_from_node(value_node, loc)
        self._add_instrs(nested)
        parts = self._aggregate_parts(value_node)
        value_exp = ExpStringConcat(parts) if parts else self._translate_expression(value_node)
        self._add_instr(Assign(loc=loc, id=PVar("__yield"),
                               exp=ExpStringConcat([ExpVar(PVar("__yield")), value_exp])))
        self._saw_yield = True

    def _translate_return(self, node: TSNode, value: Optional[TSNode] = None) -> None:
        """Translate return statement (or a lambda's body, `value`)"""
        loc = self._get_location(node)

        # Find return value (if any)
        value_exp = None
        value_node = value
        for child in (node.children if value is None else ()):
            if child.type not in ("return",):
                value_node = child
                break

        if value_node:
            value_node = self._unwrap_await(value_node)
            if value_node.type != "conditional_expression":
                self._hoist_conditionals_in(value_node, loc)
            # If the return value is a call, translate it as a call assignment
            if value_node.type == "call":
                instrs = self._translate_call_assignment("__return_val", value_node, loc)
                self._add_instrs(instrs)
                value_exp = ExpVar(PVar("__return_val"))
            elif value_node.type == "conditional_expression":
                value_exp = self._hoist_conditional(value_node, loc)
            else:
                # Extract nested calls from the expression first
                nested_call_instrs = self._extract_all_calls_from_node(value_node, loc)
                self._add_instrs(nested_call_instrs)
                parts = self._aggregate_parts(value_node)
                if parts:
                    # `return {"name": request.args.get("name")}`: the container
                    # carries its members, so a caller reading one key sees them.
                    value_exp = ExpStringConcat(parts)
                else:
                    value_exp = self._translate_expression(value_node)

        response = self._returned_response(node, value_node, value_exp) \
            if value is None and value_node is not None and value_exp is not None else None
        self._add_instr(Return(loc=loc, value=value_exp, response=response))

    # str methods: called on a str they return a str (Python's own semantics, not a library's).
    _STR_METHODS = frozenset({
        "format", "format_map", "join", "replace", "strip", "lstrip", "rstrip", "upper", "lower",
        "title", "capitalize", "casefold", "swapcase", "center", "ljust", "rjust", "zfill",
        "expandtabs", "removeprefix", "removesuffix", "translate"})

    def _returned_response(self, node: TSNode, value_node: TSNode, value_exp: Exp) -> Optional[ReturnedResponse]:
        """What a web framework that turns a view's return value into a response reads from this
        `return`: the body (the value, or a tuple's first element: Flask's `(body, status,
        headers)` / `(body, headers)`), the Content-Type literal written in a headers dict or a
        list of pairs beside it, and whether the body is a `str`. Whether that makes an HTML
        response is the pack's (`[[returned_response]]`); here only the syntax is read."""
        scope = node.parent
        while scope is not None and scope.type not in ("function_definition", "lambda", "module"):
            scope = scope.parent
        if scope is None or scope.type != "function_definition":
            return None
        inner = value_node
        while inner.type == "parenthesized_expression" and inner.named_children:
            inner = inner.named_children[0]
        content_type: Optional[str] = None
        known = True
        body_node, body_exp = inner, value_exp
        if inner.type in ("expression_list", "tuple"):
            elems = [c for c in inner.named_children if c.type != "comment"]
            if len(elems) < 2:
                return None
            body_node = elems[0]
            body_exp = self._translate_expression(body_node)
            for extra in elems[1:]:
                found = self._content_type_written(extra)
                if found is False:
                    known = False
                elif found is not None:
                    content_type = found
        # `return make_response(page)` / `return Response(page, mimetype=...)`: the response is the
        # wrapped body, so read the first argument (and a literal content_type/mimetype kwarg).
        wrappers = self._response_body_calls()
        for _ in range(3):
            if body_node.type != "call" or not wrappers:
                break
            func = body_node.child_by_field_name("function")
            resolved = self._imports.resolve(self._get_text(func)) if func is not None else None
            if resolved not in wrappers:
                break
            args_node = body_node.child_by_field_name("arguments")
            kids = [c for c in args_node.named_children if c.type != "comment"] if args_node else []
            positional = [c for c in kids if c.type not in ("keyword_argument", "list_splat", "dictionary_splat")]
            for kw in (c for c in kids if c.type == "keyword_argument"):
                key = self._get_text(kw.child_by_field_name("name"))
                if key in ("content_type", "mimetype"):
                    lit = self._literal_text(kw.child_by_field_name("value"))
                    if lit is not None:
                        content_type = lit
                    else:
                        known = False
            body_node = positional[0] if positional else next(
                (kw.child_by_field_name("value") for kw in kids if kw.type == "keyword_argument"
                 and self._get_text(kw.child_by_field_name("name")) in ("response", "body")), body_node)
            if body_node is None:
                return None
            body_exp = self._translate_expression(body_node)
        texts: List[str] = []
        string_body = self._string_built(body_node, scope, set(), texts)
        return ReturnedResponse(body=body_exp, content_type=content_type, content_type_known=known,
                                string_body=string_body,
                                markup=any(self._MARKUP.search(t) for t in texts))

    # A tag in a string literal (`<p>`, `</a>`, `<!doctype`): the body is written as markup.
    _MARKUP = re.compile(r"<\s*[A-Za-z/!]")

    def _content_type_written(self, node: TSNode):
        """The Content-Type a headers value written in a return tuple sets: the literal (str), None
        when it sets none (a status code, headers without one), False when it cannot be read (a
        variable, a computed value)."""
        if node.type in ("integer", "none"):
            return None
        pairs: List[Tuple[TSNode, TSNode]] = []
        if node.type == "dictionary":
            for p in node.named_children:
                if p.type != "pair":
                    return False                        # `**other`
                pairs.append((p.child_by_field_name("key"), p.child_by_field_name("value")))
        elif node.type in ("list", "tuple"):
            for item in node.named_children:
                kids = [c for c in item.named_children if c.type != "comment"] \
                    if item.type in ("tuple", "list") else []
                if len(kids) != 2:
                    return False
                pairs.append((kids[0], kids[1]))
        else:
            return False
        for key, val in pairs:
            text = self._literal_text(key)
            if text is None:
                return False
            if text.lower() == "content-type":
                literal = self._literal_text(val)
                return literal if literal is not None else False
        return None

    def _literal_text(self, node: Optional[TSNode]) -> Optional[str]:
        """The text of a plain string literal (no interpolation), else None."""
        if node is None or node.type != "string" or any(c.type == "interpolation" for c in node.named_children):
            return None
        content = [c for c in node.named_children if c.type == "string_content"]
        return "".join(self._get_text(c) for c in content)

    def _string_built(self, node: Optional[TSNode], scope: TSNode, seen: Set[str],
                      texts: Optional[List[str]] = None) -> bool:
        """Is `node`'s value a `str` by Python's semantics: a string literal or f-string, `+` with a
        string operand, `%` on a string, a str method called on a string (`"<p>{}</p>".format(x)`,
        `"".join(parts)`), the builtin `str(...)`, a conditional whose arms both are, or a local
        name every binding in the function gives such a value (`+=` keeps it a str)."""
        if node is None:
            return False
        t = node.type
        if t in ("string", "concatenated_string"):
            if texts is not None:
                texts.append(self._get_text(node))
            return True
        if t == "parenthesized_expression":
            return bool(node.named_children) and self._string_built(node.named_children[0], scope, seen, texts)
        if t == "binary_operator":
            op = node.child_by_field_name("operator")
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            op_text = self._get_text(op) if op is not None else ""
            if op_text == "%":
                return self._string_built(left, scope, seen, texts)
            if op_text == "+":
                return self._string_built(left, scope, seen, texts) or self._string_built(right, scope, seen, texts)
            return False
        if t == "conditional_expression":
            arms = [c for c in node.named_children]
            return len(arms) == 3 and self._string_built(arms[0], scope, seen, texts) \
                and self._string_built(arms[2], scope, seen, texts)
        if t == "call":
            func = node.child_by_field_name("function")
            if func is not None and func.type == "identifier":
                return self._get_text(func) == "str" and "str" not in self._file_bound
            if func is not None and func.type == "attribute":
                attr = func.child_by_field_name("attribute")
                return attr is not None and self._get_text(attr) in self._STR_METHODS \
                    and self._string_built(func.child_by_field_name("object"), scope, seen, texts)
            return False
        if t == "identifier":
            name = self._get_text(node)
            if name in seen:
                return True                             # a cycle: decided by the other bindings
            seen = seen | {name}
            params = scope.child_by_field_name("parameters")
            if params is not None and any(self._get_text(i) == name for p in params.named_children
                                          for i in ([p] if p.type == "identifier" else p.named_children[:1])):
                return False
            # A name every binding in this scope gives a str value; if the scope never binds it,
            # fall through to the module's top-level constants (where page templates usually live).
            local = self._bindings_are_string(name, scope, seen, texts)
            if local is not None:
                return local
            module = getattr(self, "_module_root", None)
            if module is not None and scope is not module:
                top = self._bindings_are_string(name, module, seen, texts)
                if top is not None:
                    return top
            return False
        return False

    def _scope_statements(self, scope: TSNode) -> List[TSNode]:
        """The statements of a scope: a function's body, or a module's own top-level children."""
        body = scope.child_by_field_name("body")
        return list(body.named_children) if body is not None else list(scope.named_children)

    def _bindings_are_string(self, name: str, scope: TSNode, seen: Set[str],
                             texts: Optional[List[str]]) -> Optional[bool]:
        """Whether every binding of `name` in `scope` gives it a `str` value (per `_string_built`):
        True when at least one binding does and none disagrees, False when a binding makes it a
        non-str (or the name is bound by a loop/with/import/except target), and None when the scope
        never binds the name (so the caller can look further out)."""
        bound = False
        stack = self._scope_statements(scope)
        while stack:
            n = stack.pop()
            if n.type in ("function_definition", "class_definition", "lambda"):
                continue
            if n.type == "assignment":
                left = n.child_by_field_name("left")
                names = [left] if left is not None and left.type == "identifier" else \
                    [i for i in (left.named_children if left is not None else ()) if i.type == "identifier"]
                if any(self._get_text(i) == name for i in names):
                    if left.type != "identifier" or not self._string_built(n.child_by_field_name("right"), scope, seen, texts):
                        return False
                    bound = True
            elif n.type == "augmented_assignment":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "identifier" and self._get_text(left) == name:
                    op = n.child_by_field_name("operator")
                    if op is None or self._get_text(op) != "+=":
                        return False
                    self._string_built(n.child_by_field_name("right"), scope, seen, texts)   # its text
            elif n.type in ("for_statement", "with_statement", "named_expression", "for_in_clause",
                            "global_statement", "nonlocal_statement", "import_statement",
                            "import_from_statement", "except_clause"):
                if any(c.type == "identifier" and self._get_text(c) == name
                       for c in self._descendants_shallow(n)):
                    return False
            stack.extend(n.named_children)
        return bound if bound else None

    def _descendants_shallow(self, node: TSNode):
        """The binding positions of a statement that binds names (`for x in`, `with ... as x`,
        `x := v`, `global x`, imports, `except E as x`): its targets, not its body."""
        if node.type == "for_statement":
            yield from self._iter_nodes(node.child_by_field_name("left"))
        elif node.type == "for_in_clause":
            yield from self._iter_nodes(node.child_by_field_name("left"))
        elif node.type == "named_expression":
            yield from self._iter_nodes(node.child_by_field_name("name"))
        elif node.type == "with_statement":
            for c in node.named_children:
                if c.type == "with_clause":
                    for item in c.named_children:
                        for a in item.named_children:
                            if a.type == "as_pattern":
                                tgt = a.child_by_field_name("alias")
                                yield from self._iter_nodes(tgt)
        elif node.type == "except_clause":
            for a in node.named_children:
                if a.type == "as_pattern":
                    yield from self._iter_nodes(a.child_by_field_name("alias"))
        else:
            for c in node.named_children:
                if c.type != "block":
                    yield from self._iter_nodes(c)

    @staticmethod
    def _iter_nodes(node: Optional[TSNode]):
        stack = [node] if node is not None else []
        while stack:
            n = stack.pop()
            yield n
            stack.extend(n.named_children)

    def _translate_if(self, node: TSNode) -> None:
        """Translate if statement"""
        loc = self._get_location(node)
        proc = self._current_proc
        if not proc:
            return

        # Get condition
        condition = node.child_by_field_name("condition")
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)

        # Save current node
        before_node = self._current_node

        # A call in the condition (e.g. `if Paste.query.filter_by(id=id).delete():`)
        # still executes -- emit its Call instructions so sinks reached only from a
        # branch test are analyzed, not silently dropped.
        if before_node is not None and condition is not None:
            for c in self._extract_all_calls_from_node(condition, loc):
                before_node.add_instr(c)

        # Create nodes for branches
        true_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(true_node)

        false_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(false_node)

        join_node = proc.new_node(NodeKind.JOIN)
        proc.add_node(join_node)

        # Add prunes
        if before_node:
            # True branch
            before_node.add_instr(Prune(
                loc=loc,
                condition=condition_exp,
                is_true_branch=True,
                kind=PruneKind.IF_TRUE
            ))
            proc.connect(before_node.id, true_node.id)

            # False branch
            before_node.add_instr(Prune(
                loc=loc,
                condition=condition_exp,
                is_true_branch=False,
                kind=PruneKind.IF_FALSE
            ))
            proc.connect(before_node.id, false_node.id)

        # Translate true branch (consequence)
        consequence = node.child_by_field_name("consequence")
        if consequence:
            self._current_node = true_node
            self._translate_block(consequence)
            if self._current_node:
                proc.connect(self._current_node.id, join_node.id)

        # Translate false branch (alternative)
        alternative = node.child_by_field_name("alternative")
        if alternative:
            self._current_node = false_node
            # Handle elif or else
            if alternative.type == "elif_clause":
                self._translate_elif(alternative, join_node)
            elif alternative.type == "else_clause":
                self._translate_else(alternative)
                if self._current_node:
                    proc.connect(self._current_node.id, join_node.id)
        else:
            proc.connect(false_node.id, join_node.id)

        self._current_node = join_node

    def _translate_elif(self, node: TSNode, final_join: Node) -> None:
        """Translate elif clause"""
        # Treat as nested if
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        condition = node.child_by_field_name("condition")
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)

        before_node = self._current_node

        # Emit Call instructions for any calls in the loop condition so their
        # sinks are analyzed (see _translate_if).
        if before_node is not None and condition is not None:
            for c in self._extract_all_calls_from_node(condition, loc):
                before_node.add_instr(c)

        true_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(true_node)

        false_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(false_node)

        if before_node:
            before_node.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True))
            proc.connect(before_node.id, true_node.id)

            before_node.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False))
            proc.connect(before_node.id, false_node.id)

        # True branch
        consequence = node.child_by_field_name("consequence")
        if consequence:
            self._current_node = true_node
            self._translate_block(consequence)
            if self._current_node:
                proc.connect(self._current_node.id, final_join.id)

        # Handle next alternative
        alternative = node.child_by_field_name("alternative")
        if alternative:
            self._current_node = false_node
            if alternative.type == "elif_clause":
                self._translate_elif(alternative, final_join)
            elif alternative.type == "else_clause":
                self._translate_else(alternative)
                if self._current_node:
                    proc.connect(self._current_node.id, final_join.id)
        else:
            proc.connect(false_node.id, final_join.id)

    def _translate_else(self, node: TSNode) -> None:
        """Translate else clause"""
        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)

    def _translate_while(self, node: TSNode) -> None:
        """Translate while loop"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        condition = node.child_by_field_name("condition")
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)

        before_node = self._current_node

        # Loop head
        loop_head = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(loop_head)

        # `break` has no SIL representation, so record here, the only place the
        # loop's parse tree is still available, whether any statement in the body
        # can transfer control out of the loop. The translator pairs this with the
        # loop condition to decide whether the loop can terminate at all.
        loop_head.loop_body_can_exit = body_can_exit_loop(node.child_by_field_name("body"))

        # Loop body
        body_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(body_node)

        # After loop
        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)

        # Connect before -> head
        if before_node:
            proc.connect(before_node.id, loop_head.id)

        # Head: prune for entering loop
        loop_head.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True, kind=PruneKind.LOOP_ENTER))
        proc.connect(loop_head.id, body_node.id)

        # Head: prune for exiting loop
        loop_head.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False, kind=PruneKind.LOOP_EXIT))
        proc.connect(loop_head.id, after_node.id)

        # Translate body
        body = node.child_by_field_name("body")
        if body:
            self._current_node = body_node
            self._translate_block(body)

        # Back edge
        if self._current_node:
            proc.connect(self._current_node.id, loop_head.id)

        self._current_node = after_node

    def _translate_for(self, node: TSNode) -> None:
        """Translate for loop (simplify to while-like)"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        # Get loop variable
        left = node.child_by_field_name("left")
        loop_var = self._get_text(left) if left else "_iter"

        # Get iterable
        right = node.child_by_field_name("right")
        iterable_exp = self._translate_expression(right) if right else ExpConst.null()
        if right is not None and self._current_node is not None:
            right = self._unwrap_await(right)
            if right.type == "call" and not self._is_const_table_lookup(right) and right.id not in self._key_nodes \
                    and self._items_targets(right, left) is None:
                # `for h in request.args.get("hosts").split(","):` -- lower the iterable like
                # `__iter = <call>` so a source call or method chain taints the loop variable.
                self._add_instrs(self._translate_call_assignment("__for_iter", right, loc))
                iterable_exp = ExpVar(PVar("__for_iter"))

        before_node = self._current_node

        # For simplicity, model for loop as:
        # loop_var = next(iter)  (assignment from iterable)
        # while has_next: body

        # Loop head
        loop_head = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(loop_head)

        # Loop body (includes assignment to loop var)
        body_node = proc.new_node(NodeKind.NORMAL)
        targets = [loop_var]
        if left is not None and left.type in ("pattern_list", "tuple_pattern", "list_pattern"):
            targets = [self._get_text(c) for c in left.named_children if c.type == "identifier"] or [loop_var]
        items = self._items_targets(right, left)
        if items is not None:                     # `for k, v in d.items()`: k is one of d's literal keys
            body_node.add_instr(Assign(loc=loc, id=PVar(self._get_text(items[0])), exp=ExpConst.string("")))
            body_node.add_instr(Assign(loc=loc, id=PVar(self._get_text(items[1])),
                                       exp=ExpCall(ExpConst.string("next"), [ExpVar(PVar(items[2]))])))
            targets = []
        for target in targets:                    # `for i, h in enumerate(xs)` binds both names
            body_node.add_instr(Assign(
                loc=loc,
                id=PVar(target),
                exp=ExpCall(ExpConst.string("next"), [iterable_exp])
            ))
        proc.add_node(body_node)

        # After loop
        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)

        if before_node:
            proc.connect(before_node.id, loop_head.id)

        # Loop condition (simplified)
        cond = ExpConst.boolean(True)  # Simplified: always enter
        loop_head.add_instr(Prune(loc=loc, condition=cond, is_true_branch=True, kind=PruneKind.FOR_ENTER))
        proc.connect(loop_head.id, body_node.id)

        loop_head.add_instr(Prune(loc=loc, condition=cond, is_true_branch=False, kind=PruneKind.FOR_EXIT))
        proc.connect(loop_head.id, after_node.id)

        # Translate body
        body = node.child_by_field_name("body")
        if body:
            self._current_node = body_node
            self._translate_block(body)

        if self._current_node:
            proc.connect(self._current_node.id, loop_head.id)

        self._current_node = after_node

    def _translate_try(self, node: TSNode) -> None:
        """Translate try/except/finally"""
        # The handler's control flow is not modelled below, so record that this
        # procedure's CFG understates how control can leave it.
        if self._current_proc:
            self._current_proc.has_exception_handler = True

        # try / except / else / finally as control flow. The body runs from a node of its own;
        # each handler is a branch entered from before the body and from its end (an exception
        # can leave the body anywhere, and what the body binds only adds taint); `else` follows
        # the body's normal end; the branches join and `finally` runs after the join. A return
        # or raise ends its own branch only. (The except/finally blocks have no field name in
        # the grammar, so they used to be dropped entirely, and `else` was never read.)
        proc = self._current_proc
        if proc is None:
            return
        pre = self._current_node
        body_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(body_node)
        if pre is not None:
            proc.connect(pre.id, body_node.id)
        self._current_node = body_node
        self._try_depth += 1
        try:
            body = node.child_by_field_name("body")
            if body is not None:
                self._translate_block(body)
        finally:
            self._try_depth -= 1
        after_body = self._current_node
        join = proc.new_node(NodeKind.JOIN)
        proc.add_node(join)
        joined = False

        def close() -> None:
            nonlocal joined
            cur = self._current_node
            if cur is not None and not any(isinstance(i, Return) for i in cur.instrs):
                proc.connect(cur.id, join.id)              # (a branch that returned ends there)
                joined = True

        for clause in node.children:
            if clause.type not in ("except_clause", "except_group_clause"):
                continue
            entry = proc.new_node(NodeKind.NORMAL)
            proc.add_node(entry)
            for source in (pre, after_body):
                if source is not None:
                    proc.connect(source.id, entry.id)
            self._current_node = entry
            block = self._clause_block(clause)
            if block is not None:
                self._translate_block(block)
            close()
        if after_body is not None:
            self._current_node = after_body
            else_clause = next((c for c in node.children if c.type == "else_clause"), None)
            block = self._clause_block(else_clause) if else_clause is not None else None
            if block is not None:
                self._translate_block(block)
            close()
        finally_clause = next((c for c in node.children if c.type == "finally_clause"), None)
        if finally_clause is not None and not joined and pre is not None:
            proc.connect(pre.id, join.id)       # every branch returned: the finally still runs
        self._current_node = join
        block = self._clause_block(finally_clause) if finally_clause is not None else None
        if block is not None:
            self._translate_block(block)

    @staticmethod
    def _clause_block(clause: Optional[TSNode]) -> Optional[TSNode]:
        """The block of an except / else / finally clause (only `else` names it `body`)."""
        if clause is None:
            return None
        return clause.child_by_field_name("body") or next(
            (c for c in clause.children if c.type == "block"), None)

    def _translate_with(self, node: TSNode) -> None:
        """Translate with statement: with expr as var: body"""
        loc = self._get_location(node)

        # Translate the context manager expression(s) in with_clause
        # Pattern: with open(file, 'rb') as fd: ...
        for child in node.children:
            if child.type == "with_clause":
                for item in child.children:
                    if item.type == "with_item":
                        # with_item can contain:
                        # 1. Direct call: with open(...): ...
                        # 2. as_pattern: with open(...) as fd: ...
                        call_node = None
                        alias_name = None

                        for subchild in item.children:
                            if subchild.type == "call":
                                call_node = subchild
                            elif subchild.type == "as_pattern":
                                # as_pattern contains: call "as" identifier
                                for as_child in subchild.children:
                                    if as_child.type == "call":
                                        call_node = as_child
                                    elif as_child.type == "as_pattern_target":
                                        for target_child in as_child.children:
                                            if target_child.type == "identifier":
                                                alias_name = self._get_text(target_child)

                        if call_node and alias_name:
                            # `with open(p) as fd`: fd is bound to what the call returns
                            self._add_instrs(self._translate_call_assignment(alias_name, call_node, loc))
                        elif call_node:
                            # Translate the call (e.g., open(fileName, 'wb'))
                            self._add_instrs(self._translate_call_expr(call_node))

        # Translate the body
        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)

    def _translate_match(self, node: TSNode) -> None:
        """Translate Python 3.10+ match statement (structural pattern matching)"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        # Get match subject
        subject = node.child_by_field_name("subject")
        if not subject:
            # Try to find subject in children
            for child in node.children:
                if child.type not in ("match", ":", "case_clause", "block"):
                    subject = child
                    break

        before_node = self._current_node

        # Create join node for after match
        join_node = proc.new_node(NodeKind.JOIN)
        proc.add_node(join_node)

        # Find all case clauses
        case_clauses = []
        for child in node.children:
            if child.type == "case_clause":
                case_clauses.append(child)
            elif child.type == "block":
                # Block may contain case clauses
                for block_child in child.children:
                    if block_child.type == "case_clause":
                        case_clauses.append(block_child)

        # Get subject expression for Prune conditions
        subject_exp = self._translate_expression(subject) if subject else None

        # Translate each case
        for case_node in case_clauses:
            # Create case node
            case_entry = proc.new_node(NodeKind.NORMAL)
            proc.add_node(case_entry)

            if before_node:
                proc.connect(before_node.id, case_entry.id)

            self._current_node = case_entry

            # Extract case pattern and add Prune instruction
            # This enables constant folding to eliminate unreachable cases
            pattern = next((c for c in case_node.children if c.type in ("case_pattern", "pattern")), None)
            literals = self._case_literals(pattern) if subject_exp is not None else None
            if literals:
                from ..instructions import Prune
                cond = None
                for lit in literals:
                    eq = ExpBinOp("==", subject_exp, lit)
                    cond = eq if cond is None else ExpBinOp("||", cond, eq)
                self._current_node.instrs.append(Prune(condition=cond, is_true_branch=True, loc=loc))

            # `case other:` / `case [a, *rest]:` / `case {"k": v}:` bind parts of the subject
            if subject_exp is not None and pattern is not None:
                for name in self._case_captures(pattern):
                    self._add_instr(Assign(loc=loc, id=PVar(name), exp=subject_exp))

            # Translate case body - look for the block/consequence
            for child in case_node.children:
                if child.type == "block":
                    self._translate_block(child)

            if self._current_node:
                proc.connect(self._current_node.id, join_node.id)

        self._current_node = join_node

    def _case_captures(self, pattern: TSNode) -> List[str]:
        """Names a case pattern binds (captures, `*rest`, `**kw`, `as` names, keyword patterns'
        values), never a class name, a keyword or a dotted value pattern (`Color.RED`)."""
        out: List[str] = []
        stack = [pattern]
        while stack:
            n = stack.pop()
            kids = [c for c in n.named_children if c.type != "comment"]
            if n.type == "case_pattern" and len(kids) == 1 and kids[0].type == "dotted_name":
                ids = kids[0].named_children
                if len(ids) == 1 and self._get_text(ids[0]) != "_":
                    out.append(self._get_text(ids[0]))
                continue
            if n.type == "splat_pattern":
                out += [self._get_text(c) for c in kids if c.type == "identifier" and self._get_text(c) != "_"]
                continue
            if n.type == "as_pattern" and kids and kids[-1].type == "identifier":
                out.append(self._get_text(kids[-1]))
                stack.extend(kids[:-1])
                continue
            if n.type == "keyword_pattern":
                for c in kids[1:]:
                    if c.type == "dotted_name" and len(c.named_children) == 1:
                        out.append(self._get_text(c))
                    else:
                        stack.append(c)
                continue
            if n.type == "class_pattern":
                stack.extend(kids[1:])                 # kids[0] names the class
                continue
            stack.extend(kids)
        return out

    def _case_literals(self, pattern_node: TSNode) -> Optional[List[Exp]]:
        """The literals a case pattern compares the subject with (`case 'A':`, `case 'C' | 'D':`),
        or None when the pattern is anything else (a capture `case x:`, the wildcard, a value,
        class or sequence pattern): then the case is not pruned."""
        if pattern_node is None:
            return None
        if pattern_node.type in ("case_pattern", "pattern"):
            kids = [c for c in pattern_node.named_children if c.type != "comment"]
            return self._case_literals(kids[0]) if len(kids) == 1 else None
        if pattern_node.type == "union_pattern":
            out: List[Exp] = []
            for sub in pattern_node.named_children:
                lits = self._case_literals(sub)
                if lits is None:
                    return None
                out += lits
            return out or None
        if pattern_node.type in ("string", "integer", "float") and not any(
                k.type == "interpolation" for k in pattern_node.named_children):
            return [self._translate_expression(pattern_node)]
        return None

    _LITERAL_TYPES = ("string", "integer", "float", "true", "false", "none")

    def _literal_collection(self, node):
        """The elements of a list / tuple / set literal of literals, else None."""
        if node.type not in ("list", "tuple", "set"):
            return None
        elems = [c for c in node.named_children if c.type != "comment"]
        if any(c.type not in self._LITERAL_TYPES or (c.type == "string" and any(
                k.type == "interpolation" for k in c.named_children)) for c in elems):
            return None
        return [self._translate_expression(c) for c in elems]

    def _translate_expression(self, node: TSNode) -> Exp:
        """Translate expression to SIL Exp"""
        if node is None:
            return ExpConst.null()

        if node.id in self._key_nodes:
            return ExpConst.string("")                   # the keys of a constant-keyed dict

        if node.type == "identifier":
            name = self._get_text(node)
            alias = self._aliases.get(name)
            if alias is not None:                 # a comprehension's loop variable
                return alias
            return ExpVar(PVar(name))

        elif node.type == "keyword_argument":
            # `f(g(url=q))`: the argument's value (the `name=value` text used to become a variable)
            return self._translate_expression(node.child_by_field_name("value"))

        elif node.type in ("list_splat", "dictionary_splat") and node.named_children:
            return self._translate_expression(node.named_children[0])      # `f(*args)`, `f(**kw)`

        elif node.type == "named_expression":
            # `(v := q)`: the value is v; the binding is emitted with the expression's calls
            # (`_extract_all_calls_from_node`)
            name = node.child_by_field_name("name")
            return ExpVar(PVar(self._get_text(name))) if name is not None else ExpConst.null()

        elif node.type == "expression_list":
            # `return q, 200`, `x = a, b`: a tuple written without parentheses carries its elements
            parts = [self._translate_expression(c) for c in node.named_children if c.type != "comment"]
            return parts[0] if len(parts) == 1 else ExpStringConcat(parts) if parts else ExpConst.null()

        elif node.type in ("list_comprehension", "set_comprehension", "generator_expression",
                           "dictionary_comprehension"):
            return self._comprehension_element(node)

        elif node.type in ("integer", "float"):
            text = self._get_text(node)
            try:
                if node.type == "integer":
                    return ExpConst.integer(int(text, 0))
                else:
                    return ExpConst.integer(int(float(text)))
            except ValueError:
                return ExpConst.integer(0)

        elif node.type == "concatenated_string":
            # `'<p>' f'{note}'`: adjacent literals are one string, the f-string parts with their values
            pieces = [c for c in node.named_children if c.type == "string"]
            if any(k.type == "interpolation" for c in pieces for k in c.children):
                parts = self._extract_fstring_parts(node)
                return ExpStringConcat(parts) if parts else ExpConst.string("")
            return ExpConst.string("".join(self._get_string_content(c) for c in pieces))

        elif node.type == "string":
            # Check if it's an f-string by looking for interpolation children
            has_interpolation = False
            for child in node.children:
                if child.type == "interpolation":
                    has_interpolation = True
                    break
                elif child.type == "string_start":
                    start_text = self._get_text(child)
                    if start_text.startswith('f') or start_text.startswith('F'):
                        has_interpolation = True
                        break

            if has_interpolation:
                # It's an f-string - extract parts
                parts = self._extract_fstring_parts(node)
                if parts:
                    return ExpStringConcat(parts)
                return ExpConst.string("")
            else:
                text = self._get_string_content(node)
                return ExpConst.string(text)

        elif node.type in ("true", "True"):
            return ExpConst.boolean(True)

        elif node.type in ("false", "False"):
            return ExpConst.boolean(False)

        elif node.type in ("none", "None"):
            return ExpConst.null()

        elif node.type == "binary_operator":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op_node = node.child_by_field_name("operator")

            left_exp = self._translate_expression(left)
            right_exp = self._translate_expression(right)
            op = self._get_text(op_node) if op_node else "+"

            # `fmt % (a, b)` / `fmt % {"k": v}`: every element is part of the
            # resulting string. A collection literal elsewhere keeps its
            # simplified lowering (a tuple is its first element, a dict is null),
            # so the formatted string used to carry only the first element --
            # `"%s %s" % ("a", user)` lost `user`, and `"%(n)s" % {"n": user}` too.
            if op == "%" and right is not None:
                parts = self._aggregate_parts(right)
                if parts:
                    right_exp = parts[0] if len(parts) == 1 else ExpStringConcat(parts)

            # Check for string concatenation
            if op == "+":
                # Could be string concat - create StringConcat
                return ExpStringConcat([left_exp, right_exp])

            return ExpBinOp(op, left_exp, right_exp)

        elif node.type == "comparison_operator":
            # Handle chained comparisons
            children = [c for c in node.children if c.type != "comment"]
            if len(children) >= 3:
                left = self._translate_expression(children[0])
                op = " ".join(self._get_text(children[1]).split())
                right = self._translate_expression(children[2])
                if op in ("in", "not in") and self._literal_collection(children[2]) is not None:
                    # `x in ["a", "b"]`: kept as a constant collection (a list otherwise lowers to
                    # its first element, which reads as the substring test `x in "a"`)
                    right = ExpCall(ExpConst(LITERAL_COLLECTION), self._literal_collection(children[2]))
                return ExpBinOp(op, left, right)
            return ExpConst.boolean(True)

        elif node.type == "unary_operator":
            op_node = node.child_by_field_name("operator")
            operand = node.child_by_field_name("argument")
            op = self._get_text(op_node) if op_node else "-"
            operand_exp = self._translate_expression(operand)
            return ExpUnOp(op, operand_exp)

        elif node.type == "not_operator":
            operand = node.child_by_field_name("argument")
            operand_exp = self._translate_expression(operand)
            return ExpUnOp("!", operand_exp)

        elif node.type == "boolean_operator":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op_node = node.child_by_field_name("operator")

            left_exp = self._translate_expression(left)
            right_exp = self._translate_expression(right)
            op_text = self._get_text(op_node) if op_node else "and"
            op = "&&" if op_text == "and" else "||"

            return ExpBinOp(op, left_exp, right_exp)

        elif node.type == "attribute":
            obj = node.child_by_field_name("object")
            attr = node.child_by_field_name("attribute")

            obj_exp = self._translate_expression(obj)
            attr_name = self._get_text(attr) if attr else ""

            return ExpFieldAccess(obj_exp, attr_name)

        elif node.type in ("subscript", "call") and self._is_const_table_lookup(node):
            return ExpConst.null()

        elif node.type == "subscript" and self._literal_pair_value(node) is not None:
            return self._translate_expression(self._literal_pair_value(node))   # `{"k": q}["k"]`

        elif node.type == "subscript":
            value = node.child_by_field_name("value")
            subscript = node.child_by_field_name("subscript")

            value_exp = self._translate_expression(value)
            subscript_exp = self._translate_expression(subscript)

            return ExpIndex(value_exp, subscript_exp)

        elif node.type == "await" and node.named_children:
            return self._translate_expression(self._unwrap_await(node))

        elif node.type == "call" and self._literal_getattr(node) is not None:
            return self._literal_getattr(node)        # `getattr(g, "db")` is `g.db`

        elif node.type == "call":
            func = node.child_by_field_name("function")
            partial = self._inline_partial(node)
            func_exp = self._translate_expression(self._get_call_args(partial)[0] if partial is not None else func)
            # the same argument nodes a call statement gets (a bare generator is one argument)
            args = [self._translate_expression(a) for a in self._get_call_args(node)]
            return ExpCall(func_exp, args, kwarg_names=self._kwarg_names(node))

        elif node.type == "parenthesized_expression":
            for child in node.children:
                if child.type not in ("(", ")"):
                    return self._translate_expression(child)

        elif node.type in ("list", "tuple", "set"):
            # [a, b, c], (a, b, c) or {a, b, c}
            elements = [self._translate_expression(c) for c in node.named_children if c.type != "comment"]
            if len(elements) > 1 and self._reads_every_element(node):
                return ExpStringConcat(elements)         # `" ".join(["ping", q])`, `for h in [a, q]`
            # Otherwise its first element: a call's list argument is an argv (`subprocess.run(["ls",
            # name])` runs `ls`), whose program is the first element
            return elements[0] if elements else ExpConst.null()

        elif node.type == "dictionary":
            # {k: v} - simplified: a dict carries nothing. In a file that talks to a
            # document database the dict IS the query ({"user": u, "pw": p} reaches find()),
            # so it carries its values (nested dicts and `$where` strings included).
            if self._dicts_are_queries:
                parts = self._aggregate_parts(node)
                if parts:
                    return ExpStringConcat(parts)
            return ExpConst.null()

        elif node.type == "formatted_string" or node.type == "f_string":
            parts = self._extract_fstring_parts(node)
            if parts:
                return ExpStringConcat(parts)
            return ExpConst.string("")

        elif node.type == "conditional_expression" and node.id in self._hoisted:
            return self._hoisted[node.id]                # lowered as a branch (`_hoist_conditional`)

        elif node.type == "conditional_expression":
            # Python ternary: value_if_true if condition else value_if_false
            # Structure: consequence "if" condition "else" alternative
            consequence = None
            condition = None
            alternative = None
            state = 0  # 0=consequence, 1=condition, 2=alternative
            for child in node.children:
                if child.type == "if":
                    state = 1
                    continue
                elif child.type == "else":
                    state = 2
                    continue
                elif state == 0:
                    consequence = self._translate_expression(child)
                elif state == 1:
                    condition = child  # Keep AST node for text extraction
                else:
                    alternative = self._translate_expression(child)

            # Try to evaluate the condition for constant folding
            cons_is_const = isinstance(consequence, ExpConst)
            alt_is_const = isinstance(alternative, ExpConst) if alternative else True

            # A condition of integer literals folds here (`7 * 18 > 200`); anything else is
            # left to the translator, which folds over the path's constants
            if condition:
                cond_result = _fold_literal_condition(self._get_text(condition))
                if cond_result is True:
                    return consequence if consequence else ExpConst.null()
                elif cond_result is False:
                    return alternative if alternative else ExpConst.null()

            # The condition is left to the translator, which folds it over the
            # constants the path knows (`num = 106` before `... - num > 200`).
            if consequence and alternative and condition is not None:
                return ExpTernary(self._translate_expression(condition), consequence, alternative)
            elif alternative:
                return alternative
            elif consequence:
                return consequence
            return ExpConst.null()

        # Default: return as identifier. Data in a node lowered this way is lost (the source text
        # becomes a variable name), so each such node type is recorded: `Program.unlowered_syntax`,
        # held to an allowlist by tests/test_lowering_coverage.py.
        self._unlowered[node.type] = self._unlowered.get(node.type, 0) + 1
        text = self._get_text(node)
        return ExpVar(PVar(text)) if text else ExpConst.null()

    @staticmethod
    def _conditional_parts(node: TSNode):
        """(consequence, condition, alternative) of `a if c else b`."""
        parts = [None, None, None]
        state = 0
        for child in node.children:
            if child.type == "if":
                state = 1
            elif child.type == "else":
                state = 2
            elif child.is_named and child.type != "comment":
                parts[state] = child
        return parts[0], parts[1], parts[2]

    def _hoist_conditional(self, node: TSNode, loc: Location) -> Exp:
        """`a if c else b` as a real branch: `if c: t = a else: t = b`, returning t. A guard in the
        condition then holds on its own arm, as for an if statement (`target if target in
        ALLOWED else "/home"` is the allowlisted value); written as one expression, both arms
        reached the sink unguarded. A condition of literals takes its arm directly."""
        if node.id in self._hoisted:
            return self._hoisted[node.id]
        consequence, condition, alternative = self._conditional_parts(node)
        proc, before = self._current_proc, self._current_node
        if proc is None or before is None or consequence is None or alternative is None or condition is None:
            return self._translate_expression(node)
        folded = _fold_literal_condition(self._get_text(condition))
        if folded is not None:
            return self._translate_expression(consequence if folded else alternative)
        temp = f"__cond_{self._ident_counter}"
        self._ident_counter += 1
        condition_exp = self._translate_expression(condition)
        for c in self._extract_all_calls_from_node(condition, loc):
            before.add_instr(c)
        join = proc.new_node(NodeKind.JOIN)
        proc.add_node(join)
        for value, truth, kind in ((consequence, True, PruneKind.IF_TRUE), (alternative, False, PruneKind.IF_FALSE)):
            arm = proc.new_node(NodeKind.NORMAL)
            proc.add_node(arm)
            before.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=truth, kind=kind))
            proc.connect(before.id, arm.id)
            self._current_node = arm
            self._assign_value(temp, self._unwrap_await(value), loc)
            if self._current_node is not None:
                proc.connect(self._current_node.id, join.id)
        self._current_node = join
        self._hoisted[node.id] = ExpVar(PVar(temp))
        return self._hoisted[node.id]

    def _hoist_conditionals_in(self, node: Optional[TSNode], loc: Location) -> None:
        """Hoist every conditional expression a statement evaluates (`"ping " + (q if ok else
        "x")`), so each is a branch whose condition guards its arm; lowering the statement then
        reads the hoisted value (`_hoisted`). Lambdas and comprehensions do not run here."""
        stack = [node] if node is not None else []
        while stack:
            n = stack.pop()
            if n.type == "conditional_expression":
                self._hoist_conditional(n, loc)
            elif n.type not in ("lambda", "list_comprehension", "set_comprehension", "generator_expression",
                                "dictionary_comprehension", "function_definition", "class_definition"):
                stack.extend(reversed(n.children))

    def _comprehension_element(self, node: TSNode) -> Exp:
        """`[f(x) for x in items]` as one element: `f(x)` with each loop variable read as an
        element of what it iterates (`next(items)`, as a `for` statement binds it), so a
        sanitizer in the element still counts. A dict comprehension carries its keys and values."""
        saved = dict(self._aliases)
        try:
            for clause in node.named_children:
                if clause.type != "for_in_clause":
                    continue
                left, right = clause.child_by_field_name("left"), clause.child_by_field_name("right")
                items = self._items_targets(right, left)
                if items is not None:                          # `for k, v in d.items()` (constant keys)
                    self._aliases[self._get_text(items[0])] = ExpConst.string("")
                    self._aliases[self._get_text(items[1])] = ExpCall(ExpConst.string("next"),
                                                                      [ExpVar(PVar(items[2]))])
                    continue
                element = ExpCall(ExpConst.string("next"), [self._translate_expression(right)]) \
                    if right is not None else ExpConst.null()
                stack = [left] if left is not None else []
                while stack:                                   # `for i, (k, v) in ...`
                    target = stack.pop()
                    if target.type == "identifier":
                        self._aliases[self._get_text(target)] = element
                    else:
                        stack.extend(target.named_children)
            body = node.child_by_field_name("body")
            if body is None:
                return ExpConst.null()
            if node.type == "dictionary_comprehension":
                # `{k: v for k, v in request.json.items()}` carries its keys and its values
                parts = [self._translate_expression(c) for c in body.named_children]
                return ExpStringConcat(parts) if parts else ExpConst.null()
            return self._translate_expression(body)
        finally:
            self._aliases = saved

    def _check_concat_taint(self, target: str, value_node: TSNode, loc: Location) -> None:
        """Check if string concatenation might propagate taint"""
        # This is handled by the translator, not the frontend
        # The frontend just needs to mark the concatenation
        pass

    # =========================================================================
    # Helpers
    # =========================================================================

    def _get_text(self, node: TSNode) -> str:
        """Get text of a node"""
        if node is None:
            return ""
        # Slice UTF-8 bytes (tree-sitter uses byte offsets), not the source
        # string -- otherwise multi-byte characters corrupt every later token.
        return self._source_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="replace")

    def _get_string_content(self, node: TSNode) -> str:
        """Extract string content (without quotes)"""
        text = self._get_text(node)
        # Remove quotes
        if text.startswith('"""') or text.startswith("'''"):
            return text[3:-3]
        elif text.startswith('"') or text.startswith("'"):
            return text[1:-1]
        elif text.startswith('f"') or text.startswith("f'"):
            return text[2:-1]
        return text

    def _get_location(self, node: TSNode) -> Location:
        """Get source location for a node"""
        return Location(
            file=self._filename,
            line=node.start_point[0] + 1,
            column=node.start_point[1],
            end_line=node.end_point[0] + 1,
            end_column=node.end_point[1]
        )

    # A response sink whose spec names `content_type_kwargs`, called with a literal non-HTML content
    # type there, is renamed so the XSS sink spec does not match it.
    _NON_HTML_RESPONSE_SUFFIX = "<non-html>"

    def _inline_partial(self, call_node: TSNode) -> Optional[TSNode]:
        """`functools.partial(f, a)(b)`: the inner `partial(...)` call, when it has a function."""
        func = call_node.child_by_field_name("function")
        if func is None or func.type != "call":
            return None
        inner = func.child_by_field_name("function")
        if inner is None or self._imports.resolve(self._get_text(inner)) != "functools.partial":
            return None
        args = self._get_call_args(func)
        names = self._kwarg_names(func) or [None] * len(args)
        return func if args and names[0] is None else None

    def _get_call_name(self, call_node: TSNode) -> str:
        """Get full name of function being called"""
        partial = self._inline_partial(call_node)
        if partial is not None:                   # `functools.partial(f, a)(b)` calls f(a, b)
            return self._get_text(self._get_call_args(partial)[0])
        func = call_node.child_by_field_name("function")
        if not func:
            return ""
        name = self._get_text(func)
        deferred = self._deferred_call_target(name)
        if deferred is not None:
            return deferred
        if self._has_non_html_content_type(name, call_node):
            return name + self._NON_HTML_RESPONSE_SUFFIX
        if name.rsplit(".", 1)[-1] in _parser_hardening().lxml_parse_functions and self._uses_hardened_xml_parser(call_node):
            return name + self._HARDENED_PARSER_SUFFIX
        return name

    # lxml parse functions take the parser at a position or keyword (parser-hardening.toml). A parser
    # built with `resolve_entities=False` does not expand external entities: the call is renamed
    # so the XXE sink spec does not match it (the same device as the non-HTML response above).
    # The names are `specs/data/parser-hardening.toml` `[lxml]`.
    _HARDENED_PARSER_SUFFIX = "<hardened-parser>"

    @staticmethod
    def _safe_entities(text: str) -> bool:
        kw = re.escape(_parser_hardening().lxml_safe_keyword)
        return bool(re.search(kw + r"\s*=\s*(False|0)\b", text))

    def _uses_hardened_xml_parser(self, call_node: TSNode) -> bool:
        args = [c for c in (call_node.child_by_field_name("arguments").children
                            if call_node.child_by_field_name("arguments") else [])
                if c.type not in ("(", ")", ",", "comment")]
        parser = None
        for i, a in enumerate(args):
            if a.type == "keyword_argument":
                key = a.child_by_field_name("name")
                if key is not None and self._get_text(key) == _parser_hardening().lxml_parser_keyword:
                    parser = a.child_by_field_name("value")
            elif i == _parser_hardening().lxml_parser_arg:
                parser = a
        if parser is None:
            return False
        if parser.type == "call":
            return self._safe_entities(self._get_text(parser))
        if parser.type != "identifier":
            return False
        var = self._get_text(parser)
        scope = call_node.parent
        while scope is not None and scope.type not in ("function_definition", "module"):
            scope = scope.parent
        verdicts = []
        stack = [scope] if scope is not None else []
        while stack:
            n = stack.pop()
            if n.type == "assignment":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier" \
                        and self._get_text(left) == var:
                    verdicts.append(right.type == "call" and _parser_hardening().lxml_parser in self._get_text(right)
                                    and self._safe_entities(self._get_text(right)))
            if n is scope or n.type not in ("function_definition", "class_definition"):
                stack.extend(n.children)
        return bool(verdicts) and all(verdicts)

    def _pack_says_dict_queries(self) -> bool:
        """A pack with `dict_queries` whose detect imports this file imports (document databases)."""
        packs = self.packs if self.packs is not None else default_packs()
        imported = list(self._imports.names.values())
        return any(p.dict_queries and any(v == m or v.startswith(m + ".") for v in imported for m in p.detect_imports)
                   for p in packs.for_language("python"))

    def _subscript_getitem_name(self, obj_node: Optional[TSNode]) -> Optional[str]:
        """For a method called on a subscript receiver (`engines["django"].from_string`), the call
        name `<base>.__getitem__` so value-origins can type the indexed value, but only when the
        base resolves to a container whose `__getitem__` return type is known (value-types). A
        plain dict subscript has no such entry, so this never fires on one."""
        if obj_node is None or obj_node.type != "subscript":
            return None
        base = obj_node.child_by_field_name("value")
        if base is None:
            return None
        base_text = self._get_text(base)
        if not re.fullmatch(r"[A-Za-z_][\w.]*", base_text):
            return None
        from frame.sil import value_origins
        returns = value_origins.load().get("python", ({}, {}))[0]
        resolved = self._imports.resolve(base_text) or base_text
        if f"{resolved}.__getitem__" in returns or f"{base_text}.__getitem__" in returns:
            return f"{base_text}.__getitem__"
        return None

    def _response_body_calls(self) -> Set[str]:
        """The canonical call ids whose first argument is a response body, from the packs whose
        detect imports this file imports (`flask.make_response`, `flask.Response`)."""
        packs = self.packs if self.packs is not None else default_packs()
        imported = list(self._imports.names.values())
        out: Set[str] = set()
        for p in packs.for_language("python"):
            if p.response_body_calls and any(v == m or v.startswith(m + ".")
                                             for v in imported for m in p.detect_imports):
                out.update(p.response_body_calls)
        return out

    def _deferred_call_target(self, name: str) -> Optional[str]:
        """`tasks.convert.delay(path)` -> `tasks.convert`: a method of a pack's `[[deferred_call]]`
        that runs the function it is called on with the same arguments (Celery)."""
        if "." not in name or not re.fullmatch(r"[A-Za-z_][\w.]*", name):
            return None
        target, method = name.rsplit(".", 1)
        packs = self.packs if self.packs is not None else default_packs()
        for pack in packs.for_language("python"):
            for d in pack.deferred_calls:
                if method in d.methods:
                    return target
        return None

    def _has_non_html_content_type(self, name: str, call_node: TSNode) -> bool:
        spec = self.specs.get(name) or self.specs.get(name.rsplit(".", 1)[-1])
        keys = getattr(spec, "content_type_kwargs", None)
        if not keys:
            return False
        args_node = call_node.child_by_field_name("arguments")
        for child in (args_node.children if args_node else []):
            if child.type != "keyword_argument":
                continue
            key = child.child_by_field_name("name")
            value = child.child_by_field_name("value")
            if key is None or value is None or value.type != "string":
                continue
            if self._get_text(key) in keys and "html" not in self._get_text(value).lower():
                return True
        return False

    def _get_call_args(self, call_node: TSNode) -> List[TSNode]:
        """Get argument nodes from call"""
        partial = self._inline_partial(call_node)
        args = self._get_call_args(partial)[1:] if partial is not None else []
        args_node = call_node.child_by_field_name("arguments")
        if args_node is not None and args_node.type == "generator_expression":
            return [args_node]                # `"".join(x for x in xs)`: one argument, the generator
        if args_node:
            for child in args_node.children:
                if child.type not in ("(", ")", ",", "comment"):
                    # Skip keyword argument names
                    if child.type == "keyword_argument":
                        value = child.child_by_field_name("value")
                        if value:
                            args.append(value)
                    else:
                        args.append(child)
        return args

    def _new_ident(self, prefix: str = "tmp") -> Ident:
        """Create a new unique identifier"""
        ident = Ident(prefix, self._ident_counter)
        self._ident_counter += 1
        return ident

    def _add_instr(self, instr: Instr) -> None:
        """Add instruction to current node"""
        if self._current_node:
            self._current_node.add_instr(instr)

    def _add_instrs(self, instrs: List[Instr]) -> None:
        """Add multiple instructions to current node"""
        for instr in instrs:
            self._add_instr(instr)
