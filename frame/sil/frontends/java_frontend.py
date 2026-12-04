"""
Java to Frame SIL Frontend.

This module translates Java source code to Frame SIL using tree-sitter
for parsing. It handles:
- Class and method definitions
- Variable declarations
- Method calls (with taint source/sink detection)
- Control flow (if/else, while, for, switch, try/catch)
- String operations
- Annotations (@RequestParam, etc.)
"""

import re
from fnmatch import fnmatchcase
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field


def _receivers_with_caught(type_name: str, caught) -> tuple:
    """`type_spec_receivers`, plus Throwable's rows for a type a `catch` clause of the file names
    (every caught type is a Throwable, JLS 14.20). `caught` is the file's own set, bound into its
    Program: one frontend translates every file of a project."""
    from frame.sil.specs.java_specs import type_spec_receivers as receivers
    own = receivers(type_name)
    if type_name.split("<", 1)[0].rsplit(".", 1)[-1] in caught:
        own += tuple(r for r in receivers("Throwable") if r not in own)
    return own


def _aggressive_detectors() -> bool:
    """Context-dependent detectors (field-initializer secrets) are OFF by default --
    they add false positives the sound layer can't adjudicate.
    Enable them (`[engine] aggressive_detectors = true`) only alongside LLM triage, which
    drops the context-dependent FPs while keeping the real ones."""
    from frame import config
    return bool(config.setting("engine", "aggressive_detectors"))

try:
    import tree_sitter_java as tsjava
    from tree_sitter import Language, Parser, Node as TSNode
    TREE_SITTER_JAVA_AVAILABLE = True
except ImportError:
    TREE_SITTER_JAVA_AVAILABLE = False
    TSNode = Any

from frame.sil.types import (
    Ident, PVar, Typ, TypeKind, Location,
    Exp, ExpVar, ExpConst, ExpBinOp, ExpUnOp,
    ExpFieldAccess, ExpIndex, ExpStringConcat, ExpCall, ExpTernary,
    var, const
)
from frame.sil.instructions import (
    Instr, Load, Store, Alloc, Free, Prune, Call, Assign, Return,
    TaintSource, TaintSink, Sanitize,
    TaintKind, SinkKind, PruneKind, resolve_sink_kind
)
from frame.sil.frontends._literal_fields import literal_init_procedure
from frame.sil.procedure import Procedure, Node, NodeKind, ProcSpec, Program, typed_spec_lookup
from frame.sil.frontends._syntax import first_syntax_error_line
from frame.sil.loop_exit import body_can_exit_loop
from frame.sil.metadata import (
    ClassInfo, ImportTable, annotate_program_calls, parse_annotation,
)
from frame.sil.packs import annotation_marks_entry, default_packs, entry_annotation_patterns, finish_program
from frame.sil.packs import annotation_marks_entry as _glob_any
# ProcSpec is used for type hints in _lookup_spec
from frame.sil.specs.parser_hardening import load as parser_hardening
from frame.sil.specs.shells import is_shell, load as shells
from frame.sil.specs.weak_algorithms import weak_algorithm
from frame.sil.specs.java_specs import (
    JAVA_SPECS, PERMISSIVE_VERIFIERS, type_spec_receivers,
    JAVA_FACTORY_RETURN_TYPES, JAVA_RETURN_TYPES, JAKARTA_MIGRATED, JAVA_STRING_METHOD_TYPES,
    JAVA_LANG_TYPES, UMBRELLA_PACKAGE_ROOTS, JAVA_STRING_STATIC_TYPES, JAVA_BUILDER_TYPES,
    JAVA_BUILDER_SELF_METHODS, JAVA_CAPACITY_CONSTRUCTORS, JAVA_SUPERTYPES)
from frame.sil.specs.guards import load as _guards


_QUALIFIED_CLASS = re.compile(r"(?:[a-z_][a-z0-9_]*\.)+[A-Z][A-Za-z0-9_$]*$")


def _without_package(written: str) -> str:
    """`java.nio.ByteBuffer.allocate` -> `ByteBuffer.allocate`: rows name classes, not packages."""
    return re.sub(r"^(?:[a-z_][a-z0-9_]*\.)+(?=[A-Z])", "", written)


def _source_or_sink(spec: ProcSpec) -> bool:
    """A row that decides a flow (a source, a sink or a sanitizer), as opposed to a propagator:
    such a row is found only through a type, a class or a plain function, never a bare name."""
    return bool(spec.is_source or spec.is_sink or spec.is_sanitizer)


def _names_a_class(written: str) -> bool:
    """Is a written callee headed by a class (or is it a plain function / constructor)?"""
    if written.startswith(("new ", "@")) or "." not in written:
        return True
    head = written.split(".", 1)[0]
    return head[:1].isupper() or bool(re.match(r"(?:[a-z_][a-z0-9_]*\.)+[A-Z]", written))


class JavaFrontend:
    """
    Translates Java source code to Frame SIL.

    Usage:
        frontend = JavaFrontend()
        program = frontend.translate(source_code, "Example.java")

        from frame.sil import SILTranslator
        translator = SILTranslator(program)
        checks = translator.translate_program()
    """

    packs = None   # a frame.sil.packs.PackSet; None = the built-in packs

    def __init__(self, specs: Dict[str, ProcSpec] = None):
        """
        Initialize the Java frontend.

        Args:
            specs: Library specifications (defaults to JAVA_SPECS)
        """
        if not TREE_SITTER_JAVA_AVAILABLE:
            raise ImportError(
                "tree-sitter-java is required. "
                "Install with: pip install tree-sitter-java"
            )

        self.parser = Parser(Language(tsjava.language()))
        self.specs = specs or JAVA_SPECS

        # State during translation
        self._filename = "<unknown>"
        self._source = ""
        self._current_proc: Optional[Procedure] = None
        self._current_node: Optional[Node] = None
        self._node_counter = 0
        self._ident_counter = 0
        self._current_class: Optional[str] = None
        # Constant propagation for path-sensitive switch analysis
        self._constant_values: Dict[str, Any] = {}
        # Properties objects a method loads from a classpath resource: name -> its entries
        # (None: loaded from something else, or from two resources)
        self._loaded_properties: Dict[str, Optional[Dict[str, str]]] = {}
        # Declared type of each name visible in the method being translated
        # (fields of the enclosing class, then parameters and locals), so a
        # call is matched to the specs of its receiver's type, not its name.
        self._field_types: Dict[str, str] = {}
        self._class_constants: Dict[str, Optional[str]] = {}   # final String fields of the class
        self._var_types: Dict[str, str] = {}
        # Locals whose RUNTIME class is their declared type: initialised with
        # `new T(...)` of that type and never re-assigned (see exact_class).
        self._exact_vars: set = set()
        # Methods declared by the class being translated: an unqualified (or
        # `this.`) call to one of them is that method, never a library API.
        self._class_methods: set = set()
        self._current_class_annotations: list = []
        self._nested_calls: Dict[Tuple[int, int], str] = {}
        self._lambda_names: Dict[int, str] = {}
        self._spec_receivers: set = {k.split(".")[0] for k in JAVA_SPECS if "." in k}
        self._lambda_parents: List[Tuple[Procedure, Procedure]] = []
        self._receiver_facts: Dict[str, set] = {}
        self._handler_lambdas: set = set()
        self._qualified_names: set = set()
        self._method_refs: List[Tuple[Optional[str], str, str]] = []
        self._program: Optional[Program] = None
        self._in_call_args = False
        self._imports = ImportTable()
        self._last_lambdas: List[Tuple[str, TSNode]] = []
        self._static_members: Dict[str, str] = {}
        self._static_star: List[str] = []
        self._package = ""
        self._local_types: Dict[str, str] = {}
        # Overload resolution: static types (primitives and arrays included),
        # type variables in scope, return types of the class's methods.
        self._field_static_types: Dict[str, str] = {}
        self._static_types: Dict[str, str] = {}
        self._class_type_vars: set = set()
        self._type_vars: set = set()
        self._class_method_returns: Dict[str, set] = {}
        self._class_supers: List[str] = []
        self._method_locals: set = set()        # names the current method declares
        self._static_methods: set = set()       # the current class's static methods
        self._class_superclass: Optional[str] = None

    def translate(self, source_code: str, filename: str = "<unknown>") -> Program:
        """Translate Java source code to SIL Program."""
        self._filename = filename
        self._source = source_code
        self._source_bytes = source_code.encode("utf-8")
        self._node_counter = 0
        self._ident_counter = 0
        self._nested_calls = {}
        self._lambda_names = {}
        self._lambda_parents = []
        self._handler_lambdas = set()
        self._method_refs = []
        self._in_call_args = False
        # Node types lowered as a variable named by their source text (the data they carry is
        # lost): `Program.unlowered_syntax`, held to an allowlist by tests/test_lowering_coverage_java.py.
        self._unlowered: Dict[str, int] = {}
        # Values lowered once into a temporary before the statement that uses them (a ternary), and
        # expressions with an effect (an assignment, an instanceof binding) already emitted, by the
        # node's byte range: an expression translated twice (a sink re-reads its argument) is
        # evaluated once.
        self._hoisted_values: Dict[Tuple[int, int], str] = {}
        self._evaluated: set = set()
        self._switch_results: List[Optional[str]] = []      # the enclosing switch expressions' values
        # Enclosing statements a `break` / `continue` can leave: (kind, label, break target,
        # continue target); kind is "loop", "switch" or "block" (a labelled block).
        self._jumps: List[Tuple[str, Optional[str], Any, Any]] = []
        self._pending_label: Optional[str] = None         # the label written on the next statement

        tree = self.parser.parse(self._source_bytes)
        self._throwable_types = caught = self._caught_types(tree.root_node)
        program = Program(library_specs=self.specs.copy(), language="java",
                          type_spec_receivers=lambda t: _receivers_with_caught(t, caught))
        program.source_files.append(filename)
        program.syntax_error_line = first_syntax_error_line(tree.root_node)
        self._program = program

        self._imports, self._package, self._local_types = self._collect_declarations(tree.root_node)
        self._static_members, self._static_star = self._collect_static_imports(tree.root_node)
        # simple names the file also spells with a package (`java.sql.Statement st`): library types
        self._qualified_names = set(re.findall(r"\b[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\.([A-Z]\w*)", source_code))
        program.imports = self._imports.as_dict()

        self._receiver_facts = self._collect_receiver_facts(tree.root_node)
        self._translate_compilation_unit(tree.root_node, program)
        program.unlowered_syntax = dict(self._unlowered)
        self._apply_method_references(program)
        for lam, parent in self._lambda_parents:             # the parents' names are final now
            lam.parent = parent.name
        annotate_program_calls(program, self._imports, self._local_types)
        self._propagate_interprocedural_taint(tree.root_node, program)
        self._scan_required_flags(tree.root_node, program)
        self._scan_deserialization(tree.root_node, program)
        # An explicit off switch (Spring Security's `csrf().disable()`) is a hardening
        # finding like any other: reported wherever the configuration says so.
        self._scan_disabled_protections(tree.root_node, program)
        program.import_wildcards = list(self._imports.wildcards)
        finish_program(program, self.packs, source_code)
        self._apply_neutral_specs(program)
        return program

    def _collect_static_imports(self, root: TSNode):
        """({member -> qualified class} of `import static a.B.m;`, [qualified classes] of
        `import static a.B.*;`)."""
        members: Dict[str, str] = {}
        star: List[str] = []
        for child in root.children:
            if child.type != "import_declaration" or not any(c.type == "static" or self._get_text(c) == "static"
                                                             for c in child.children):
                continue
            ident = next((c for c in child.named_children if c.type in ("scoped_identifier", "identifier")), None)
            if ident is None:
                continue
            name = self._get_text(ident)
            if any(c.type == "asterisk" for c in child.children):
                star.append(name)
            elif "." in name:
                cls, member = name.rsplit(".", 1)
                members[member] = cls
        return members, star

    def _collect_declarations(self, root: TSNode):
        """(import table, package, {declared type -> qualified name}) for the file."""
        table = ImportTable()
        package = ""
        for child in root.children:
            if child.type == "package_declaration":
                ident = next((c for c in child.named_children
                              if c.type in ("scoped_identifier", "identifier")), None)
                package = self._get_text(ident) if ident is not None else ""
            elif child.type == "import_declaration":
                ident = next((c for c in child.named_children
                              if c.type in ("scoped_identifier", "identifier")), None)
                if ident is None:
                    continue
                name = self._get_text(ident)
                if any(c.type == "asterisk" for c in child.children):
                    table.wildcards.append(name)
                else:
                    table.bind(name.rsplit(".", 1)[-1], name)
        types: Dict[str, str] = {}
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in ("class_declaration", "interface_declaration", "enum_declaration",
                          "record_declaration", "annotation_type_declaration"):
                nm = n.child_by_field_name("name")
                if nm is not None:
                    simple = self._get_text(nm)
                    types.setdefault(simple, f"{package}.{simple}" if package else simple)
            stack.extend(n.children)
        return table.finish(), package, types

    def _declared_bases(self, node: TSNode) -> List[str]:
        """Superclass and interfaces of a type declaration, as written (no generics)."""
        holders = [node.child_by_field_name(f) for f in ("superclass", "interfaces")]
        holders += [c for c in node.named_children if c.type == "extends_interfaces"]  # `interface A extends B, C`
        found = [t for h in holders if h is not None
                 for t in self._descendants(h, stop=("type_arguments",))
                 if t.type in ("type_identifier", "scoped_type_identifier")
                 and t.parent is not None and t.parent.type != "scoped_type_identifier"]
        found.sort(key=lambda t: t.start_byte)
        return [self._get_text(t).split("<")[0] for t in found]

    def _record_class_info(self, node: TSNode, program: Program, kind: str) -> None:
        nm = node.child_by_field_name("name")
        if nm is None:
            return
        name = self._get_text(nm)
        bases = self._declared_bases(node)
        fields: List[str] = []
        field_annotations: Dict[str, List[Any]] = {}
        field_types: Dict[str, str] = {}
        injected = [a for p in self._file_packs() for a in p.injected_field_annotations]   # [[injected_field]]
        body = node.child_by_field_name("body")
        for member in (body.named_children if body is not None else ()):
            if member.type == "field_declaration":
                # Fields that something else fills in or that never change are not the object's
                # externally-bound state: collaborators a container injects (the packs'
                # `[[injected_field]]` annotations), constants.
                anns = [parse_annotation(t, self._imports, value_alias=True) for t in self._get_annotations(member)]
                ty = member.child_by_field_name("type")
                for d in member.named_children:          # declared types and annotations of every field
                    if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                        fname = self._get_text(d.child_by_field_name("name"))
                        if ty is not None:
                            field_types[fname] = re.sub(r"\s+", "", self._get_text(ty))
                        if anns:
                            field_annotations[fname] = anns
                managed = any(_glob_any(injected, a.name, a.canonical) for a in anns)
                mods = next((c for c in member.children if c.type == "modifiers"), None)
                fixed = mods is not None and bool(re.search(r"\b(static|final)\b", self._get_text(mods)))
                if managed or fixed:
                    continue
                for d in member.named_children:
                    if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                        fields.append(self._get_text(d.child_by_field_name("name")))
        type_params: List[str] = []
        tps = node.child_by_field_name("type_parameters")
        for tp in (tps.named_children if tps is not None else ()):
            ident = next((c for c in tp.named_children if c.type in ("type_identifier", "identifier")), None)
            if tp.type == "type_parameter" and ident is not None:
                type_params.append(self._get_text(ident))
        base_args: Dict[str, List[str]] = {}
        holders = [node.child_by_field_name(f) for f in ("superclass", "interfaces")]
        holders += [c for c in node.named_children if c.type == "extends_interfaces"]
        for h in holders:
            for g in (self._descendants(h, stop=()) if h is not None else ()):
                if g.type != "generic_type" or not g.named_children:
                    continue
                args = next((c for c in g.named_children if c.type == "type_arguments"), None)
                if args is None:
                    continue
                head = self._get_text(g.named_children[0]).split("<")[0].rsplit(".", 1)[-1]
                base_args.setdefault(head, [self._get_text(a).split("<")[0].rsplit(".", 1)[-1].strip()
                                            for a in args.named_children])
        program.class_info[name] = ClassInfo(
            name=name, kind=kind, bases=bases, fields=fields,
            field_annotations=field_annotations, field_types=field_types,
            type_params=type_params, base_type_args=base_args,
            canonical_bases=[self._imports.resolve(b) or self._local_types.get(b) or b for b in bases],
            annotations=[parse_annotation(a, self._imports, value_alias=True)
                         for a in self._get_annotations(node)],
            package=self._package or None)

    def _translate_compilation_unit(self, root: TSNode, program: Program) -> None:
        """Translate Java compilation unit"""
        for child in root.children:
            if child.type == "class_declaration":
                self._translate_class(child, program)
            elif child.type == "interface_declaration":
                self._translate_interface(child, program)
            elif child.type == "enum_declaration":
                self._translate_enum(child, program)

    @staticmethod
    def _class_members(body: Optional[TSNode]) -> List[TSNode]:
        """The members of a class body; an enum's methods and fields sit one level down, in its
        `enum_body_declarations`."""
        out: List[TSNode] = []
        for c in (body.children if body is not None else ()):
            if c.type == "enum_body_declarations":
                out.extend(c.children)
            elif c.is_named:
                out.append(c)
        return out

    def _translate_class(self, node: TSNode, program: Program) -> None:
        """Translate class definition"""
        name_node = node.child_by_field_name("name")
        class_name = self._get_text(name_node) if name_node else "UnknownClass"
        outer_class, outer_fields = self._current_class, self._field_types
        outer_methods = self._class_methods
        self._current_class = class_name
        self._record_class_info(node, program, {"enum_declaration": "enum", "interface_declaration": "interface"}
                                .get(node.type, "class"))
        outer_class_anns = self._current_class_annotations
        self._current_class_annotations = program.class_info[class_name].annotations \
            if class_name in program.class_info else []

        body = node.child_by_field_name("body")
        members = self._class_members(body)
        self._class_methods = {
            self._get_text(c.child_by_field_name("name"))
            for c in members
            if c.type == "method_declaration" and c.child_by_field_name("name") is not None}
        outer_static_methods = self._static_methods
        self._static_methods = {
            self._get_text(c.child_by_field_name("name"))
            for c in members
            if c.type == "method_declaration" and c.child_by_field_name("name") is not None
            and any(m.type == "modifiers" and "static" in self._get_text(m).split() for m in c.children)}
        outer_static, outer_tvars = self._field_static_types, self._class_type_vars
        outer_returns = self._class_method_returns
        self._class_type_vars = outer_tvars | self._type_params(node)
        self._type_vars = set(self._class_type_vars)
        self._field_types = {}
        self._field_static_types = {}
        outer_constants = self._class_constants
        self._class_constants = {}
        declared = program.declared_fields.setdefault(class_name, set())
        for f in members:
            if f.type == "field_declaration":
                final = any(m.type == "modifiers" and "final" in self._get_text(m).split() for m in f.children)
                for d in f.named_children:
                    if d.type == "variable_declarator":
                        fname = self._get_text(d.child_by_field_name("name"))
                        declared.add(fname)
                        value = d.child_by_field_name("value")
                        if final and value is not None and value.type == "string_literal":
                            self._class_constants[fname] = self._string_literal_value(value)
                        t = self._type_name(f.child_by_field_name("type"),
                                            d.child_by_field_name("value"))
                        if t:
                            self._field_types[fname] = t
                        st = self._static_type(f.child_by_field_name("type"), d.child_by_field_name("value"))
                        if st:
                            self._field_static_types[fname] = st
        self._var_types = dict(self._field_types)
        self._var_chains = {}
        self._static_types = dict(self._field_static_types)
        # Return types of the class's methods, by name (overloads may differ).
        self._class_method_returns = {}
        for c in members:
            if c.type == "method_declaration" and c.child_by_field_name("name") is not None:
                self._class_method_returns.setdefault(
                    self._get_text(c.child_by_field_name("name")), set()).add(
                    self._static_type(c.child_by_field_name("type")))
        # Declared supertypes: a class without any is closed for overload
        # resolution (no inherited overload can hide behind it).
        supers = []
        for field_name in ("superclass", "interfaces"):
            sn = node.child_by_field_name(field_name)
            if sn is not None:
                supers += [self._get_text(t).split("<")[0].rsplit(".", 1)[-1]
                           for t in self._descendants(sn, stop=("type_arguments",))
                           if t.type in ("type_identifier", "scoped_type_identifier")
                           and t.parent is not None and t.parent.type != "scoped_type_identifier"]
        program.class_supertypes[class_name] = supers
        outer_supers, self._class_supers = self._class_supers, supers
        outer_superclass = self._class_superclass
        sc = node.child_by_field_name("superclass")
        sc_type = next((t for t in self._descendants(sc, stop=("type_arguments",))
                        if t.type in ("type_identifier", "scoped_type_identifier")), None) if sc is not None else None
        self._class_superclass = self._get_text(sc_type).split("<")[0].rsplit(".", 1)[-1] if sc_type is not None else None
        if body:
            for child in members:
                if child.type == "method_declaration":
                    if child.child_by_field_name("body") is None:
                        # `abstract`/`native`: no body, so no procedure. An empty one would be
                        # what a call resolves to (hiding the subclass that implements it).
                        continue
                    proc = self._translate_method(child)
                    if proc:
                        proc.class_name = class_name
                        proc.class_open = bool(supers)
                        proc.name = f"{class_name}.{proc.name}"
                        program.add_procedure(proc)
                elif child.type == "constructor_declaration":
                    proc = self._translate_constructor(child)
                    if proc:
                        proc.class_name = class_name
                        proc.class_open = bool(supers)
                        proc.name = f"{class_name}.<init>"
                        program.add_procedure(proc)
                elif child.type == "class_declaration":
                    # Handle inner classes
                    self._translate_class(child, program)
            self._var_types = dict(self._field_types)
            self._var_chains = {}
            # Field-initializer translation: aggressive mode only (pair with LLM
            # triage, which tells a real secret from a benign config constant).
            if _aggressive_detectors():
                self._translate_field_initializers(body, class_name, program)
            else:
                self._translate_literal_fields(body, class_name, program)
                # Initializers that make a call run like code (`PIN = new Random().nextInt(n)`),
                # so its specs apply; literal ones stay with the literal pass above.
                self._translate_field_initializers(body, class_name, program, calls_only=True)

        self._current_class, self._field_types = outer_class, outer_fields
        self._class_constants = outer_constants
        self._current_class_annotations = outer_class_anns
        self._class_methods = outer_methods
        self._field_static_types, self._class_type_vars = outer_static, outer_tvars
        self._class_method_returns = outer_returns
        self._class_supers = outer_supers
        self._static_methods = outer_static_methods
        self._class_superclass = outer_superclass

    def _translate_field_initializers(self, body: TSNode, class_name: str,
                                      program: Program, calls_only: bool = False) -> None:
        """Translate class field initializers into a synthetic <clinit> procedure.

        field_declaration nodes carry variable_declarator children just like a
        local variable declaration, so we reuse _translate_local_var_declaration.
        This lets the usage-based/taint sinks (insecure random, weak crypto,
        hardcoded secret) fire on field initializers, and populates constant
        tracking for later value resolution (e.g. a weak Cipher spec constant).
        """
        fields = [c for c in body.children if c.type == "field_declaration"]
        if calls_only:
            fields = [f for f in fields if self._initializer_calls(f)]
        has_init = any(
            any(gc.type == "variable_declarator" and gc.child_by_field_name("value")
                for gc in f.children)
            for f in fields)
        if not has_init:
            return
        proc = Procedure(name=f"{class_name}.<clinit>", params=[],
                         ret_type=Typ.unknown_type(),
                         loc=self._get_location(body), is_method=True)
        proc.is_static = True
        self._current_proc = proc
        self._node_counter = 0
        self._constant_values = {}
        self._loaded_properties = {}
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry
        for f in fields:
            self._translate_local_var_declaration(f)
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id
        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)
        self._current_proc = None
        program.add_procedure(proc)

    @staticmethod
    def _initializer_calls(field: TSNode) -> bool:
        """A field declaration whose initializer makes a method call or creates an object
        (outside a lambda or anonymous class body, which run later)."""
        stack = [v for d in field.children if d.type == "variable_declarator"
                 for v in [d.child_by_field_name("value")] if v is not None]
        while stack:
            n = stack.pop()
            if n.type in ("method_invocation", "object_creation_expression"):
                return True
            if n.type not in ("lambda_expression", "class_body"):
                stack.extend(n.children)
        return False

    def _translate_literal_fields(self, body: TSNode, class_name: str,
                                  program: Program) -> None:
        """Lower plain string-literal field initializers (``String password =
        "..."``) so hardcoded credentials in fields are visible to the literal
        scanner. Narrower than ``_translate_field_initializers`` (no sinks)."""
        assigns = []
        for field_node in body.children:
            if field_node.type != "field_declaration":
                continue
            for decl in field_node.children:
                if decl.type != "variable_declarator":
                    continue
                name = decl.child_by_field_name("name")
                value = decl.child_by_field_name("value")
                if name is None or value is None or value.type != "string_literal":
                    continue
                assigns.append(Assign(loc=self._get_location(decl),
                                      id=PVar(self._get_text(name)),
                                      exp=self._translate_expression(value)))
        proc = literal_init_procedure(f"{class_name}.<clinit>",
                                      self._get_location(body), assigns)
        if proc is not None:
            program.add_procedure(proc)

    def _translate_interface(self, node: TSNode, program: Program) -> None:
        """Translate interface (skip method bodies as they're abstract), except the methods whose
        annotation IS the implementation: a MyBatis mapper's `@Select("... ${name} ...")`."""
        self._record_class_info(node, program, "interface")
        name_node = node.child_by_field_name("name")
        body = node.child_by_field_name("body")
        if name_node is None or body is None:
            return
        iface = self._get_text(name_node)
        for member in body.named_children:
            if member.type == "method_declaration":
                proc = self._mybatis_mapper_method(member, iface)
                if proc is not None:
                    program.add_procedure(proc)
        if any(m.type == "method_declaration" and m.child_by_field_name("body") is not None
               for m in body.named_children):
            # `default` / `static` methods have bodies: analysed like a class's methods
            self._translate_class(node, program)

    def _mybatis_mapper_method(self, member: TSNode, iface: str) -> Optional[Procedure]:
        """A method whose annotation is a pack's `[[annotated_query]]` (MyBatis `@Select`) and whose
        query text substitutes a parameter (`${...}`, spliced into the statement, unlike the bound
        `#{...}`): a procedure that sinks those parameters."""
        annotations = self._get_annotations(member)
        parsed = [parse_annotation(a, self._imports, value_alias=True) for a in annotations]
        query = next((q for p in self._file_packs() for q in p.annotated_queries
                      if any(_glob_any(q.annotations, a.name, a.canonical) for a in parsed)), None)
        if query is None:
            return None
        sql = ""
        mods = next((c for c in member.children if c.type == "modifiers"), None)
        for ann in (mods.children if mods is not None else ()):
            if ann.type == "annotation":
                pa = parse_annotation(self._get_text(ann), self._imports, value_alias=True)
                if _glob_any(query.annotations, pa.name, pa.canonical):
                    sql += " ".join(self._get_text(n).strip('"') for n in self._descendants(ann, stop=())
                                    if n.type == "string_fragment")
        roots = {m.group("name") for m in query.substitution.finditer(sql)}
        if not roots:
            return None
        params_node = member.child_by_field_name("parameters")
        names: List[Tuple[str, str]] = []           # (java name, name the SQL uses)
        for ch in (params_node.children if params_node is not None else ()):
            if ch.type != "formal_parameter":
                continue
            nm = ch.child_by_field_name("name")
            if nm is None:
                continue
            java = self._get_text(nm)
            sql_name = java
            for a in self._get_annotations(ch):
                pa = parse_annotation(a, self._imports, value_alias=True)
                if query.param_name_annotation and pa.name == query.param_name_annotation and pa.args.get("value"):
                    sql_name = str(pa.args["value"]).strip('"')
            names.append((java, sql_name))
        hit = [j for j, sn in names if sn in roots]
        if not hit and len(names) == 1 and query.lone_parameter:     # a lone parameter is `${anything}`
            hit = [names[0][0]]
        if not hit:
            return None
        loc = self._get_location(member)
        proc = Procedure(name=f"{iface}.{self._get_text(member.child_by_field_name('name'))}",
                         params=[(PVar(j), Typ.unknown_type()) for j, _ in names],
                         ret_type=Typ.unknown_type(), loc=loc, is_method=True)
        proc.class_name = iface
        proc.annotations = parsed
        proc.param_type_names = self._param_type_names(member)
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        for j in hit:
            entry.add_instr(TaintSink(loc=loc, exp=ExpVar(PVar(j)), kind=resolve_sink_kind(query.kind),
                                      description=query.description or f"{j} is spliced into the query text"))
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id
        proc.connect(entry.id, exit_node.id)
        return proc

    def _translate_enum(self, node: TSNode, program: Program) -> None:
        """Translate enum (similar to class)"""
        self._translate_class(node, program)

    # =========================================================================
    # Interprocedural taint (one-hop, intra-file)
    # =========================================================================

    def _identifiers_in(self, node: TSNode) -> set:
        """All identifier names referenced in a subtree (bounded walk)."""
        names: set = set()
        stack = [node]
        while stack:
            n = stack.pop()
            if n.type == "identifier":
                names.add(self._get_text(n))
            stack.extend(n.children)
        return names

    def _collect_calls(self, node: TSNode, calls: List[Tuple[str, List[set]]]) -> None:
        """Collect same-instance method calls: (callee_name, [set-of-ids per arg])."""
        if node.type == "method_invocation":
            obj = node.child_by_field_name("object")
            # Only same-instance helper calls (bare `foo(...)` or `this.foo(...)`)
            # -- calls on other objects are sinks/library calls, not local helpers.
            if obj is None or self._get_text(obj) == "this":
                name_node = node.child_by_field_name("name")
                callee = self._get_text(name_node) if name_node else None
                args_node = node.child_by_field_name("arguments")
                arg_ids: List[set] = []
                if args_node is not None:
                    for a in args_node.children:
                        if a.type in ("(", ")", ",", "line_comment", "block_comment"):
                            continue
                        # Identifiers ANYWHERE in the arg (handles `a + "-" + b`),
                        # so taint flows through concatenations/expressions.
                        arg_ids.append(self._identifiers_in(a))
                if callee:
                    calls.append((callee, arg_ids))
        for ch in node.children:
            self._collect_calls(ch, calls)

    def _propagate_interprocedural_taint(self, root: TSNode, program: Program) -> None:
        """Propagate taint from request-bound params through same-file helper calls.

        Real controllers split the source from the sink: an endpoint takes the
        request-bound parameter and passes it to a private helper that builds and
        runs the query. Without following that hop, the sink is never reached. We
        do a lightweight, name-based, fixpoint propagation: if a caller passes one
        of its tainted parameters straight into a same-class method, that method's
        corresponding parameter becomes a taint source too.
        """
        methods: Dict[str, Dict[str, Any]] = {}
        overloaded: set = set()
        # request-binding parameter annotations, as the packs' entry points name them (@RequestParam)
        packs = self.packs if self.packs is not None else default_packs()
        binding = [pa for p in packs.for_language("java") for e in p.entrypoints for pa in e.param_annotation]

        def collect(mnode: TSNode) -> None:
            name_node = mnode.child_by_field_name("name")
            if not name_node:
                return
            params_node = mnode.child_by_field_name("parameters")
            pnames: List[Optional[str]] = []
            req_bound: set = set()
            if params_node is not None:
                idx = 0
                for ch in params_node.children:
                    if ch.type in ("formal_parameter", "spread_parameter"):
                        nn = ch.child_by_field_name("name")
                        pnames.append(self._get_text(nn) if nn else None)
                        anns = [parse_annotation(a, self._imports, value_alias=True)
                                for a in self._get_annotations(ch)]
                        if any(_glob_any(binding, a.name, a.canonical) for a in anns):
                            req_bound.add(idx)
                        idx += 1
            calls: List[Tuple[str, List[Optional[str]]]] = []
            body = mnode.child_by_field_name("body")
            if body is not None:
                self._collect_calls(body, calls)
            # Last definition wins on overload/name clash (best-effort, intra-file); an
            # overloaded name is not propagated into at all (see below).
            if self._get_text(name_node) in methods:
                overloaded.add(self._get_text(name_node))
            methods[self._get_text(name_node)] = {
                "params": pnames, "req": set(req_bound),
                "tainted": set(req_bound), "calls": calls}

        def walk(n: TSNode) -> None:
            if n.type == "method_declaration":
                collect(n)
            for ch in n.children:
                walk(ch)
        walk(root)
        if not methods:
            return

        # Fixpoint: tainted arg passed to a helper taints the helper's param.
        for _ in range(10):
            changed = False
            for info in methods.values():
                tainted_names = {info["params"][i] for i in info["tainted"]
                                 if i < len(info["params"]) and info["params"][i]}
                for callee, arg_ids in info["calls"]:
                    cinfo = methods.get(callee)
                    if cinfo is None or callee in overloaded:
                        continue        # which overload is called is not decided by the name
                    for j, ids in enumerate(arg_ids):
                        if (ids & tainted_names) and j < len(cinfo["params"]) \
                                and j not in cinfo["tainted"]:
                            cinfo["tainted"].add(j)
                            changed = True
            if not changed:
                break

        # Emit TaintSource for propagated params (request-bound ones already have one).
        for proc in program.procedures.values():
            simple = proc.name.split(".")[-1]
            info = methods.get(simple)
            if info is None or proc.entry_node is None:
                continue
            propagated = info["tainted"] - info["req"]
            if not propagated:
                continue
            entry = proc.nodes.get(proc.entry_node)
            if entry is None:
                continue
            for j in sorted(propagated):
                if j >= len(proc.params):
                    continue
                pvar = proc.params[j][0]
                entry.instrs.insert(0, TaintSource(
                    loc=proc.loc, var=pvar, kind=TaintKind.USER_INPUT,
                    description="Interprocedural: tainted argument passed from caller"))

    # =========================================================================
    # Cookie-flags typestate (CWE-1004 HttpOnly, CWE-614 Secure)
    # =========================================================================

    def _cookie_assignment_target(self, node: TSNode) -> Optional[str]:
        """The variable a `new Cookie(...)` expression is assigned to, or None
        (e.g. when it is passed inline to addCookie)."""
        p = node.parent
        while p is not None:
            if p.type == "variable_declarator":
                nm = p.child_by_field_name("name")
                return self._get_text(nm) if nm is not None else None
            if p.type == "assignment_expression":
                left = p.child_by_field_name("left")
                return self._get_text(left) if left is not None else None
            if p.type in ("argument_list", "method_invocation"):
                return None
            p = p.parent
        return None

    def _scan_required_flags(self, root: TSNode, program: Program) -> None:
        """Typestate check for the packs' `[[required_flag]]` entries (servlet cookies' Secure and
        HttpOnly). Per method, the objects on which `setter(value)` is called are tracked; at an
        escape call (`response.addCookie(c)`) an object without it, or one created inline there, is
        a finding. Tracking per-object state (rather than matching a pattern) keeps it precise."""
        flags = [f for p in self._file_packs() for f in p.required_flags]
        if not flags:
            return
        methods: List[TSNode] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in ("method_declaration", "constructor_declaration"):
                methods.append(n)
            stack.extend(n.children)
        hits: Dict[int, List[Location]] = {i: [] for i in range(len(flags))}
        for m in methods:
            body = m.child_by_field_name("body")
            if body is None:
                continue
            calls = []
            st = [body]
            while st:
                c = st.pop()
                if c.type == "method_invocation":
                    name_node = c.child_by_field_name("name")
                    obj = c.child_by_field_name("object")
                    args = c.child_by_field_name("arguments")
                    arg0 = next((a for a in (args.children if args is not None else ())
                                 if a.type not in ("(", ")", ",", "line_comment", "block_comment")), None)
                    calls.append((self._get_text(name_node) if name_node is not None else "",
                                  self._get_text(obj) if obj is not None else "", arg0, c))
                st.extend(c.children)
            for i, flag in enumerate(flags):
                set_on = {obj for mname, obj, arg0, _ in calls
                          if mname == flag.setter and obj and arg0 is not None and self._get_text(arg0) == flag.value}
                for mname, _, arg0, c in calls:
                    if mname not in flag.escape or arg0 is None:
                        continue
                    if arg0.type == "identifier":
                        if self._get_text(arg0) not in set_on:
                            hits[i].append(self._get_location(c))
                    elif arg0.type == "object_creation_expression":
                        typ = arg0.child_by_field_name("type")
                        written = self._get_text(typ) if typ is not None else ""
                        if _glob_any(flag.types, written, self._imports.names.get(written.split(".")[-1])):
                            hits[i].append(self._get_location(c))
        for i, flag in enumerate(flags):
            sink = self._synthetic_sink(program, flag.kind, flag.description)
            self._emit_findings_proc(program, f"<{flag.id}>", sink, hits[i])

    def _scan_deserialization(self, root: TSNode, program: Program) -> None:
        """Flag construction of an inherently-unsafe deserializer (CWE-502).

        `new ObjectInputStream(...)` / `new XMLDecoder(...)` exist only to
        deserialize with an API that has no safe mode for untrusted input, so
        constructing one is the deserialization point. This is usage-based (the
        dangerous API itself), keeping it precise and framework-general.
        """
        hits: List[Location] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "object_creation_expression":
                typ = n.child_by_field_name("type")
                if typ is not None and \
                        self._get_text(typ).split(".")[-1] in parser_hardening().unsafe_deserializers:
                    hits.append(self._get_location(n))
            stack.extend(n.children)
        self._emit_findings_proc(program, "<unsafe-deserialize>",
                                 "__unsafe_deserialize__", hits)

    def _scan_disabled_protections(self, root: TSNode, program: Program) -> None:
        """The packs' `[[disabled_protection]]` entries (Spring Security's CSRF): `x.csrf().disable()`
        (a disable method called on a configurer call's result), `csrf(c -> c.disable())` (a lambda
        whose body only calls a disable method on its parameter) or `csrf(Configurer::disable)`."""
        entries = [d for p in self._file_packs() for d in p.disabled_protections]
        for d in entries:
            hits: List[Location] = []
            stack = [root]
            while stack:
                n = stack.pop()
                stack.extend(n.children)
                if n.type != "method_invocation":
                    continue
                name_node = n.child_by_field_name("name")
                mname = self._get_text(name_node) if name_node is not None else ""
                if mname in d.disable:
                    obj = n.child_by_field_name("object")
                    onn = obj.child_by_field_name("name") if obj is not None and obj.type == "method_invocation" else None
                    if onn is not None and self._get_text(onn) in d.configurer:
                        hits.append(self._get_location(n))
                elif mname in d.configurer:
                    args = n.child_by_field_name("arguments")
                    if any(self._only_disables(a, d.disable) for a in (args.named_children if args is not None else ())):
                        hits.append(self._get_location(n))
            self._emit_findings_proc(program, f"<{d.id}>", self._synthetic_sink(program, d.kind, d.description), hits)

    def _only_disables(self, arg: TSNode, disable: List[str]) -> bool:
        """`c -> c.disable()` / `Configurer::disable`: a customizer that switches the protection off."""
        if arg.type == "method_reference":
            return self._get_text(arg).rsplit("::", 1)[-1].strip() in disable
        if arg.type == "lambda_expression":
            body = arg.child_by_field_name("body")
            if body is not None and body.type == "block" and len(body.named_children) == 1 \
                    and body.named_children[0].type == "expression_statement":
                body = body.named_children[0].named_children[0] if body.named_children[0].named_children else None
            if body is not None and body.type == "method_invocation":
                nm = body.child_by_field_name("name")
                return nm is not None and self._get_text(nm) in disable
        return False

    def _emit_findings_proc(self, program: Program, name: str,
                            sink_name: str, hits: List[Location]) -> None:
        """Emit one synthetic procedure PER finding.

        Each usage-based finding gets its own procedure so the scanner reports
        them all -- multiple usage sinks in a single procedure get collapsed to
        one finding.
        """
        for i, loc in enumerate(hits):
            proc = Procedure(name=f"{name}-{i}", params=[], ret_type=Typ.unknown_type(),
                             loc=loc, is_method=False)
            entry = proc.new_node(NodeKind.ENTRY)
            proc.add_node(entry)
            proc.entry_node = entry.id
            entry.add_instr(Call(loc=loc, ret=None,
                                 func=ExpConst.string(sink_name), args=[]))
            exit_node = proc.new_node(NodeKind.EXIT)
            proc.add_node(exit_node)
            proc.exit_node = exit_node.id
            proc.connect(entry.id, exit_node.id)
            program.add_procedure(proc)

    def _translate_method(self, node: TSNode) -> Optional[Procedure]:
        """Translate method definition"""
        name_node = node.child_by_field_name("name")
        if not name_node:
            return None

        method_name = self._get_text(name_node)
        params = self._translate_parameters(node)

        # Check for annotations that mark taint sources
        annotations = self._get_annotations(node)

        proc = Procedure(
            name=method_name,
            params=params,
            ret_type=Typ.unknown_type(),
            loc=self._get_location(node),
            is_method=True,
        )
        proc.has_varargs = self._has_varargs(node)
        proc.param_type_names = self._param_type_names(node)
        proc.ret_type_name = self._static_type(node.child_by_field_name("type"))
        proc.annotations = [parse_annotation(a, self._imports, value_alias=True) for a in annotations]
        pnode = node.child_by_field_name("parameters")
        for ch in (pnode.children if pnode is not None else ()):
            if ch.type in ("formal_parameter", "spread_parameter"):
                pn = ch.child_by_field_name("name")
                anns = self._get_annotations(ch)
                if pn is not None and anns:
                    proc.param_annotations[self._get_text(pn)] = [
                        parse_annotation(a, self._imports, value_alias=True) for a in anns]
                tn = ch.child_by_field_name("type")
                if pn is not None and tn is not None:
                    proc.param_types[self._get_text(pn)] = self._get_text(tn).split("<")[0].strip()

        # Modifiers as written (annotations aside)
        for child in node.children:
            if child.type == "modifiers":
                proc.modifiers = [self._get_text(m) for m in child.children
                                  if m.type not in ("marker_annotation", "annotation")]
                proc.is_static = "static" in proc.modifiers

        self._current_proc = proc
        self._node_counter = 0
        self._constant_values = {}  # Reset constant tracking for each method
        self._loaded_properties = self._properties_loads(node)
        self._var_types = self._method_var_types(node)
        self._var_chains = {}

        # Create entry node
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry

        # Translate body
        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)

        # Create exit node
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id

        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)

        self._current_proc = None
        return proc

    def _translate_constructor(self, node: TSNode) -> Optional[Procedure]:
        """Translate constructor"""
        name_node = node.child_by_field_name("name")
        method_name = self._get_text(name_node) if name_node else "<init>"
        params = self._translate_parameters(node)

        proc = Procedure(
            name=method_name,
            params=params,
            ret_type=Typ.unknown_type(),
            loc=self._get_location(node),
            is_method=True,
        )
        proc.has_varargs = self._has_varargs(node)
        proc.param_type_names = self._param_type_names(node)
        proc.ret_type_name = self._static_type(node.child_by_field_name("type"))

        self._current_proc = proc
        self._node_counter = 0
        self._var_types = self._method_var_types(node)
        self._var_chains = {}

        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry

        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)

        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id

        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)

        self._current_proc = None
        return proc

    def _get_annotations(self, node: TSNode) -> List[str]:
        """Get annotations from a method or parameter"""
        annotations = []
        for child in node.children:
            if child.type == "modifiers":
                for mod in child.children:
                    if mod.type == "marker_annotation" or mod.type == "annotation":
                        annotations.append(self._get_text(mod))
        return annotations

    def _param_type_names(self, node: TSNode) -> List[Optional[str]]:
        """Static parameter types (overload resolution); a varargs parameter
        `T... xs` is `T[]`, a type variable is None."""
        saved = self._type_vars
        self._type_vars = self._class_type_vars | self._type_params(node)
        try:
            params = node.child_by_field_name("parameters")
            out = []
            for c in (params.named_children if params else ()):
                if c.type == "formal_parameter":
                    out.append(self._static_type(c.child_by_field_name("type")))
                elif c.type == "spread_parameter":
                    t = next((x for x in c.named_children if x.type not in
                              ("modifiers", "variable_declarator", "identifier")), None)
                    st = self._static_type(t)
                    out.append(st + "[]" if st else None)
            return out
        finally:
            self._type_vars = saved

    _NUMERIC_RANK = {"byte": 1, "short": 2, "char": 2, "int": 3, "long": 4, "float": 5, "double": 6}
    _BOXED = {"Integer": "int", "Long": "long", "Short": "short", "Byte": "byte",
              "Character": "char", "Float": "float", "Double": "double", "Boolean": "boolean"}
    # Result types of String methods, by name: specs/data/java-types.toml.
    _STRING_METHOD_TYPES = JAVA_STRING_METHOD_TYPES

    def _promote(self, a: Optional[str], b: Optional[str]) -> Optional[str]:
        """Binary numeric promotion (JLS 5.6.2), through unboxing."""
        a, b = self._BOXED.get(a, a), self._BOXED.get(b, b)
        if a not in self._NUMERIC_RANK or b not in self._NUMERIC_RANK:
            return None
        wider = max(a, b, key=lambda t: self._NUMERIC_RANK[t])
        return "int" if self._NUMERIC_RANK[wider] < 3 else wider

    def _arg_type(self, arg: TSNode, depth: int = 0) -> Optional[str]:
        """Static type of an expression when the file makes it evident (JLS
        typing of literals, variables, operators, casts, `new`, the class's own
        methods and common String methods); None when unknown."""
        if arg is None or depth > 8:
            return None
        t = arg.type
        if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
                 "binary_integer_literal"):
            return "long" if self._get_text(arg).lower().endswith("l") else "int"
        if t in ("decimal_floating_point_literal", "hex_floating_point_literal"):
            return "float" if self._get_text(arg).lower().endswith("f") else "double"
        if t in ("true", "false"):
            return "boolean"
        if t == "character_literal":
            return "char"
        if t in ("string_literal", "text_block"):
            return "String"
        if t == "null_literal":
            return "null"
        if t == "this":
            return self._current_class
        if t == "identifier":
            return self._static_types.get(self._get_text(arg))
        if t == "parenthesized_expression" and arg.named_child_count == 1:
            return self._arg_type(arg.named_children[0], depth + 1)
        if t == "cast_expression":
            return self._static_type(arg.child_by_field_name("type"))
        if t == "object_creation_expression":
            return self._static_type(arg.child_by_field_name("type"))
        if t == "array_creation_expression":
            elem = self._static_type(arg.child_by_field_name("type"))
            dims = sum(self._get_text(c).count("[") for c in arg.children
                       if c.type in ("dimensions_expr", "dimensions"))
            return elem + "[]" * max(dims, 1) if elem else None
        if t == "field_access":
            obj = arg.child_by_field_name("object")
            if obj is not None and obj.type == "this":
                return self._field_static_types.get(self._get_text(arg.child_by_field_name("field")))
            return None
        if t == "update_expression":
            return self._arg_type(arg.named_children[0], depth + 1) if arg.named_children else None
        if t == "unary_expression":
            op = self._get_text(arg.child_by_field_name("operator") or arg)
            operand = self._arg_type(arg.child_by_field_name("operand"), depth + 1)
            if op == "!":
                return "boolean"
            return self._promote(operand, "int") if operand else None
        if t == "binary_expression":
            op_node = arg.child_by_field_name("operator")
            op = self._get_text(op_node) if op_node is not None else ""
            left = self._arg_type(arg.child_by_field_name("left"), depth + 1)
            right = self._arg_type(arg.child_by_field_name("right"), depth + 1)
            if op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||", "instanceof"):
                return "boolean"
            if op == "+" and "String" in (left, right):
                return "String"
            if op in ("<<", ">>", ">>>"):
                return self._promote(left, "int")
            if op in ("&", "|", "^") and left == right == "boolean":
                return "boolean"
            return self._promote(left, right)
        if t == "ternary_expression":
            a = self._arg_type(arg.child_by_field_name("consequence"), depth + 1)
            b = self._arg_type(arg.child_by_field_name("alternative"), depth + 1)
            return a if a == b else None
        if t == "method_invocation":
            name_n, obj = arg.child_by_field_name("name"), arg.child_by_field_name("object")
            name = self._get_text(name_n) if name_n is not None else ""
            if obj is None or obj.type == "this":
                returns = self._class_method_returns.get(name)
                if returns and len(returns) == 1:
                    return next(iter(returns))
                return None
            if name in ("toString", "name") and not self._get_method_args(arg):
                return "String"
            if name == "hashCode" and not self._get_method_args(arg):
                return "int"
            if self._arg_type(obj, depth + 1) == "String":
                return self._STRING_METHOD_TYPES.get(name)
            if self._get_text(obj) == "String" and name in JAVA_STRING_STATIC_TYPES:
                return JAVA_STRING_STATIC_TYPES[name]
            return JAVA_FACTORY_RETURN_TYPES.get(name)
        return None

    @staticmethod
    def _has_varargs(node: TSNode) -> bool:
        params = node.child_by_field_name("parameters")
        return params is not None and any(c.type == "spread_parameter" for c in params.named_children)

    def _translate_parameters(self, node: TSNode) -> List[Tuple[PVar, Typ]]:
        """Translate method parameters"""
        params = []
        params_node = node.child_by_field_name("parameters")
        if params_node:
            for child in params_node.children:
                if child.type == "formal_parameter" or child.type == "spread_parameter":
                    name_node = child.child_by_field_name("name")
                    if name_node:
                        param_name = self._get_text(name_node)
                        params.append((PVar(param_name), Typ.unknown_type()))
        return params

    def _translate_block(self, node: TSNode) -> None:
        """Translate block of statements"""
        for child in node.children:
            if child.type not in ("{", "}"):
                self._translate_statement(child)

    # Constructors whose single int argument is a capacity: an attacker-chosen one makes the JVM
    # allocate that much up front (CWE-770). With any other argument (a collection, a String)
    # they copy, so the sink applies only when the argument is known to be integral.
    _CAPACITY_TYPES = JAVA_CAPACITY_CONSTRUCTORS       # java-types.toml [allocation]
    _INTEGRAL = frozenset({"int", "long", "short", "byte", "char", "Integer", "Long", "Short", "Byte", "Character"})

    def _allocation_size_sinks(self, node: TSNode) -> List[Instr]:
        """A TaintSink (alloc_size) for each size an array creation or a capacity constructor in
        this statement takes from a non-constant expression (nested classes and lambdas are their
        own procedures)."""
        out: List[Instr] = []
        for n in self._descendants(node, stop=("class_body", "lambda_expression")):
            sizes: List[TSNode] = []
            if n.type == "array_creation_expression":
                sizes = [d.named_children[0] for d in n.named_children
                         if d.type == "dimensions_expr" and d.named_children]
            elif n.type == "object_creation_expression":
                typ = n.child_by_field_name("type")
                name = self._get_text(typ).split("<", 1)[0].rsplit(".", 1)[-1] if typ is not None else ""
                args = n.child_by_field_name("arguments")
                first = args.named_children if args is not None else []
                if name in self._CAPACITY_TYPES and first and self._arg_type(first[0]) in self._INTEGRAL:
                    sizes = [first[0]]
            for size in sizes:
                if size.type in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
                                 "binary_integer_literal", "character_literal"):
                    continue
                out.append(TaintSink(loc=self._get_location(size), exp=self._hoisted_expression(size),
                                     kind=SinkKind.ALLOC_SIZE,
                                     description="Allocation sized by a non-constant value (CWE-770)"))
        return out

    def _translate_statement(self, node: TSNode) -> None:
        """Translate a statement"""
        if node.type in ("expression_statement", "local_variable_declaration", "return_statement"):
            self._add_instrs(self._allocation_size_sinks(node))
        if node.type == "expression_statement":
            self._translate_expression_statement(node)
        elif node.type == "local_variable_declaration":
            self._translate_local_var_declaration(node)
        elif node.type == "return_statement":
            self._translate_return(node)
        elif node.type == "if_statement":
            self._translate_if(node)
        elif node.type == "while_statement":
            self._translate_while(node)
        elif node.type == "for_statement":
            self._translate_for(node)
        elif node.type == "enhanced_for_statement":
            self._translate_enhanced_for(node)
        elif node.type == "try_statement":
            self._translate_try(node)
        elif node.type == "try_with_resources_statement":
            self._translate_try_with_resources(node)
        elif node.type in ("switch_expression", "switch_statement"):
            self._translate_switch(node)
        elif node.type == "throw_statement":
            self._translate_throw(node)
        elif node.type == "block":
            self._translate_block(node)
        elif node.type == "do_statement":
            self._translate_do(node)
        elif node.type == "yield_statement":
            self._translate_yield(node)
        elif node.type == "synchronized_statement":
            # `synchronized (lock) { ... }`: the lock is evaluated, then the body runs once
            lock = next((c for c in node.named_children if c.type == "parenthesized_expression"), None)
            if lock is not None:
                self._translate_effect(lock)
            body = node.child_by_field_name("body")
            if body is not None:
                self._translate_block(body)
        elif node.type == "labeled_statement":
            self._translate_labeled(node)
        elif node.type in ("break_statement", "continue_statement"):
            self._translate_jump(node)
        elif node.type == "explicit_constructor_invocation":
            self._translate_constructor_invocation(node)
        elif node.type in ("class_declaration", "record_declaration", "enum_declaration",
                           "interface_declaration") and self._program is not None:
            self._translate_local_class(node)
        elif node.type in self._NO_DATA_STATEMENTS:
            pass
        else:
            # A statement kind not lowered above must not take its body with it: the statements
            # and blocks it holds still run (declarations of local types are their own scope).
            key = "statement:" + node.type
            self._unlowered[key] = self._unlowered.get(key, 0) + 1
            for child in node.named_children:
                if child.type == "block" or child.type.endswith("_statement") \
                        or child.type == "local_variable_declaration":
                    self._translate_statement(child)

    # Statements that carry no data: empty statements, comments, and `assert` (disabled unless the
    # JVM runs with -ea).
    _NO_DATA_STATEMENTS = frozenset({
        ";", "line_comment", "block_comment", "assert_statement",
    })

    def _translate_labeled(self, node: TSNode) -> None:
        """`outer: for (...) {...}`: the label names the statement, which runs as written; a
        `break outer` / `continue outer` inside leaves it. A labelled block ends where `break`
        jumps to."""
        label_node = next((c for c in node.named_children if c.type == "identifier"), None)
        label = self._get_text(label_node) if label_node is not None else None
        for child in node.named_children:
            if child is label_node:
                continue
            if child.type in ("for_statement", "enhanced_for_statement", "while_statement",
                              "do_statement", "switch_statement", "switch_expression"):
                self._pending_label = label
                self._translate_statement(child)
            elif self._current_proc is not None and self._current_node is not None:
                proc = self._current_proc
                after = proc.new_node(NodeKind.NORMAL)
                proc.add_node(after)
                self._jumps.append(("block", label, after, None))
                try:
                    self._translate_statement(child)
                finally:
                    self._jumps.pop()
                if self._current_node is not None:
                    proc.connect(self._current_node.id, after.id)
                self._current_node = after
            else:
                self._translate_statement(child)
            self._pending_label = None

    def _push_jump(self, kind: str, brk, cont=None) -> None:
        self._jumps.append((kind, self._pending_label, brk, cont))
        self._pending_label = None

    def _translate_jump(self, node: TSNode) -> None:
        """`break` / `continue` (with or without a label) is an edge to the statement it leaves
        (the end of the loop, switch or labelled block) or to the loop's next iteration. The
        statements after it in the same block are unreachable."""
        proc = self._current_proc
        if proc is None or self._current_node is None:
            return
        label_node = next((c for c in node.named_children if c.type == "identifier"), None)
        label = self._get_text(label_node) if label_node is not None else None
        is_break = node.type == "break_statement"
        target = None
        for kind, lab, brk, cont in reversed(self._jumps):
            if label is not None:
                if lab == label:
                    target = brk if is_break else cont
                    break
            elif is_break and kind in ("loop", "switch"):
                target = brk
                break
            elif not is_break and kind == "loop":
                target = cont
                break
        if target is None:
            return
        proc.connect(self._current_node.id, target.id)
        dead = proc.new_node(NodeKind.NORMAL)             # what follows in the block is unreachable
        proc.add_node(dead)
        self._current_node = dead

    def _translate_constructor_invocation(self, node: TSNode) -> None:
        """`super(args)` / `this(args)` in a constructor: a call of the superclass's (or this
        class's other) constructor with those arguments."""
        kind = next((c for c in node.children if c.type in ("super", "this")), None)
        args_node = node.child_by_field_name("arguments")
        if kind is None or args_node is None:
            return
        owner = self._current_class if kind.type == "this" else (self._class_superclass or "Object")
        loc = self._get_location(node)
        args = [a for a in args_node.named_children if a.type not in ("line_comment", "block_comment")]
        name = f"new {owner}"
        instrs, args_exp = self._translate_args(args, loc, via=name)
        lams = self._last_lambdas
        self._add_instrs(instrs)
        self._add_instr(Call(loc=loc, ret=None, func=ExpConst.string(name), args=args_exp,
                             arg_types=[self._arg_type(a) for a in args], callee_class=owner))
        self._add_instrs(self._invoke_lambdas(lams, name, loc))

    # Per-method state a local class declaration's own methods would overwrite.
    _METHOD_STATE = ("_current_proc", "_current_node", "_node_counter", "_constant_values",
                     "_loaded_properties", "_var_types", "_var_chains", "_static_types", "_exact_vars",
                     "_type_vars", "_method_locals", "_in_call_args", "_jumps", "_pending_label",
                     "_switch_results")

    def _translate_local_class(self, node: TSNode) -> None:
        """A class declared inside a method body: its methods are procedures of their own, like a
        member class's (declaring it runs nothing)."""
        saved = {k: getattr(self, k) for k in self._METHOD_STATE if hasattr(self, k)}
        self._jumps, self._switch_results, self._pending_label = [], [], None
        try:
            self._translate_class(node, self._program)
        finally:
            for k, v in saved.items():
                setattr(self, k, v)

    def _translate_expression_statement(self, node: TSNode) -> None:
        """Translate expression statement"""
        for child in node.named_children:
            self._translate_effect(child)

    def _translate_effect(self, expr: Optional[TSNode]) -> None:
        """An expression evaluated for its effect (an expression statement, a `for` init or
        update): a call, an assignment, an increment, a creation (`new FileOutputStream(p);`
        runs the constructor); anything else is evaluated for the calls and assignments it
        holds."""
        if expr is None:
            return
        t = expr.type
        loc = self._get_location(expr)
        if t == "method_invocation":
            self._add_instrs(self._translate_method_call(expr))
        elif t == "assignment_expression":
            self._translate_assignment(expr)
        elif t == "update_expression":
            self._translate_update(expr)
        elif t == "object_creation_expression":
            tmp = f"$new{self._ident_counter}"
            self._ident_counter += 1
            self._add_instrs(self._translate_object_creation_assignment(tmp, expr, loc))
        elif t in ("line_comment", "block_comment", "identifier", "this") or t.endswith("_literal"):
            pass
        else:
            self._hoisted_expression(expr)

    @staticmethod
    def _peel_cast_call(node: Optional[TSNode]) -> Optional[TSNode]:
        """`return (String) xp.evaluate(q, doc)`: the call under a cast, so it is lowered as a call."""
        cur = node
        if cur is None or cur.type != "cast_expression":
            return None
        while cur is not None and cur.type in ("cast_expression", "parenthesized_expression"):
            cur = cur.child_by_field_name("value") if cur.type == "cast_expression" else \
                next((c for c in cur.named_children), None)
        return cur if cur is not None and cur.type == "method_invocation" else None

    def _peel_cast_chain(self, node: Optional[TSNode]) -> Optional[TSNode]:
        """`(Article) em.createQuery(q).getSingleResult()` -> the call: a cast around a CHAINED
        call changes nothing about the data, and the call must be lowered as a call; so must a
        call on a receiver whose declared type has a spec row for the method
        (`(String) names.nextElement()` on an Enumeration). (A cast around a plain `map.get(k)` is
        left alone: it is analysed in its cast form.)"""
        cur = node
        while cur is not None and cur.type in ("cast_expression", "parenthesized_expression"):
            inner = cur.child_by_field_name("value") if cur.type == "cast_expression" else \
                next((c for c in cur.named_children), None)
            cur = inner
        if cur is not None and cur.type == "method_invocation":
            obj = cur.child_by_field_name("object")
            if obj is not None and obj.type == "method_invocation":
                return cur
            name = cur.child_by_field_name("name")
            recv_type = self._receiver_type(cur) if obj is not None and name is not None else None
            if recv_type and any(f"{r}.{self._get_text(name)}" in self.specs
                                 for r in self._type_receivers(recv_type.rsplit(".", 1)[-1])):
                return cur
        return node

    def _translate_local_var_declaration(self, node: TSNode) -> None:
        """Translate local variable declaration"""
        for child in node.children:
            if child.type == "variable_declarator":
                name_node = child.child_by_field_name("name")
                value_node = self._peel_cast_chain(child.child_by_field_name("value"))

                if name_node:
                    var_name = self._get_text(name_node)
                    loc = self._get_location(child)

                    if value_node:
                        if value_node.type == "method_invocation":
                            instrs = self._translate_call_assignment(var_name, value_node, loc)
                            self._add_instrs(instrs)
                        elif value_node.type == "object_creation_expression":
                            self._note_binding(var_name, None)
                            instrs = self._translate_object_creation_assignment(var_name, value_node, loc)
                            self._add_instrs(instrs)
                        elif value_node.type == "lambda_expression" and self._program is not None:
                            lam = self._lower_lambda(value_node, "<assign>")
                            self._add_instr(Assign(loc=loc, id=PVar(var_name), exp=ExpConst.string(lam)))
                            self._add_instrs(self._invoke_lambda(lam, value_node, "", loc))
                        else:
                            self._note_binding(var_name, None)
                            exp = self._translate_expression(value_node)
                            self._add_instr(Assign(loc=loc, id=PVar(var_name), exp=exp))
                            # Track constant values for dead path elimination
                            if value_node.type == "string_literal":
                                text = self._get_text(value_node)
                                if len(text) >= 2:
                                    self._constant_values[var_name] = text[1:-1]  # Remove quotes
                            elif value_node.type == "decimal_integer_literal":
                                # Track integer constants for ternary condition evaluation
                                try:
                                    self._constant_values[var_name] = int(self._get_text(value_node))
                                except ValueError:
                                    pass
                    else:
                        self._add_instr(Assign(loc=loc, id=PVar(var_name), exp=ExpConst.null()))

    def _translate_assignment(self, node: TSNode) -> None:
        """Translate assignment"""
        left = node.child_by_field_name("left")
        right = self._peel_cast_chain(node.child_by_field_name("right"))

        if not left or not right:
            return

        target = self._target_name(left)
        loc = self._get_location(node)
        op_node = node.child_by_field_name("operator")
        op = self._get_text(op_node) if op_node is not None else "="
        self._constant_values.pop(target, None)            # no longer the constant it was declared with
        if op != "=" or left.type == "array_access":
            # `x += e` is `x = x + e` (the value is combined with the target's, never replaced by
            # it); `a[i] = e` writes one element: the array keeps what it held and gains e's data.
            value = self._assigned_value(right, loc)
            if op != "=":
                current = self._translate_expression(left)
                base_op = op[:-1]
                value = ExpStringConcat([current, value]) if base_op == "+" else ExpBinOp(base_op, current, value)
            self._write_target(left, value, loc)
            return
        if right.type != "method_invocation":
            self._note_binding(target, None)

        if right.type == "method_invocation":
            instrs = self._translate_call_assignment(target, right, loc)
            self._add_instrs(instrs)
        elif right.type == "object_creation_expression":
            instrs = self._translate_object_creation_assignment(target, right, loc)
            self._add_instrs(instrs)
        elif right.type == "lambda_expression" and self._program is not None:
            lam = self._lower_lambda(right, "<assign>")
            self._add_instr(Assign(loc=loc, id=PVar(target), exp=ExpConst.string(lam)))
            self._add_instrs(self._invoke_lambda(lam, right, "", loc))
        else:
            exp = self._translate_expression(right)
            self._add_instr(Assign(loc=loc, id=PVar(target), exp=exp))

    def _this_field_is_bare(self, fname: str) -> bool:
        """`this.f` names the same value as a bare `f`: f is a typed field of the class and no
        parameter or local of the method shadows it."""
        return (fname in self._field_types and self._current_proc is not None
                and fname not in {p.name for p, _ in self._current_proc.params}
                and fname not in self._method_locals)

    def _target_name(self, left: TSNode) -> str:
        """The variable an assignment writes: `this.f = v` writes the field by its bare name, as
        a read of `this.f` reads it (`_this_field_is_bare`), so a later `f` sees the value."""
        if left.type == "field_access":
            obj, field = left.child_by_field_name("object"), left.child_by_field_name("field")
            if obj is not None and obj.type == "this" and field is not None \
                    and self._this_field_is_bare(self._get_text(field)):
                return self._get_text(field)
        return self._get_text(left)

    def _assigned_value(self, right: TSNode, loc: Location) -> Exp:
        """The value an assignment writes, with a call or creation lowered as one (into a
        temporary) so its spec and callee apply."""
        if right.type in ("method_invocation", "object_creation_expression"):
            tmp = f"$as{self._ident_counter}"
            self._ident_counter += 1
            if right.type == "method_invocation":
                self._add_instrs(self._translate_call_assignment(tmp, right, loc))
            else:
                self._add_instrs(self._translate_object_creation_assignment(tmp, right, loc))
            return ExpVar(PVar(tmp))
        return self._translate_expression(right)

    def _write_target(self, left: TSNode, value: Exp, loc: Location) -> None:
        """`target = value` for an assignment target. An array element (`a[i] = v`, `a[i][j] = v`)
        is a weak update of the array (`a = a + v`): the other elements keep their data."""
        if left.type == "array_access":
            base = left
            while base is not None and base.type == "array_access":
                base = base.child_by_field_name("array")
            if base is None:
                return
            array = self._translate_expression(base)
            name = str(array.var) if isinstance(array, ExpVar) else self._get_text(base)
            self._note_binding(name, None)
            self._add_instr(Assign(loc=loc, id=PVar(name), exp=ExpBinOp("+", ExpVar(PVar(name)), value)))
            return
        target = self._target_name(left)
        self._note_binding(target, None)
        self._add_instr(Assign(loc=loc, id=PVar(target), exp=value))

    # -- declared types ------------------------------------------------------

    _NO_TYPE = ""  # a name declared with conflicting types: type unknown

    def _type_name(self, type_node: Optional[TSNode], value: Optional[TSNode] = None) -> Optional[str]:
        """The class a declared type names, as spec keys spell it: generics
        and package qualifiers dropped (`java.util.List<String>` -> `List`).
        `var` takes the class of a `new T(...)` initializer or a documented
        factory's return type (JAVA_FACTORY_RETURN_TYPES). Primitives and
        arrays have no methods to match, so None."""
        if type_node is None:
            return None
        if type_node.type == "generic_type":
            type_node = next((c for c in type_node.named_children
                              if c.type in ("type_identifier", "scoped_type_identifier")), None)
            if type_node is None:
                return None
        if type_node.type == "scoped_type_identifier":
            parts = self._get_text(type_node).split(".")
            owners = [p for p in parts[:-1] if p[:1].isupper()]
            # `Request.Builder` / `Map.Entry`: a nested class keeps its outer class's name
            return ".".join(owners[-1:] + parts[-1:])
        if type_node.type == "type_identifier":
            text = self._get_text(type_node)
            if text == "var":
                if value is not None and value.type == "object_creation_expression":
                    return self._type_name(value.child_by_field_name("type"))
                if value is not None and value.type == "method_invocation":
                    # the documented return type of the call (`c.createStatement()`, the
                    # class's own `getConn()`), else a documented factory's
                    name = value.child_by_field_name("name")
                    return self._call_result_type(value) or (
                        JAVA_FACTORY_RETURN_TYPES.get(self._get_text(name)) if name else None)
                return None
            return text
        return None

    def _declared_types(self, root: TSNode, typer=None) -> Dict[str, str]:
        """Declared type of every name declared under `root` (parameters,
        locals, for-each variables, resources, catch and lambda parameters).
        Nested class bodies are not entered. A name
        declared with two different types maps to _NO_TYPE."""
        typer = typer or self._type_name
        types: Dict[str, str] = {}

        def record(name_node, type_name):
            if name_node is None:
                return
            name = self._get_text(name_node)
            if type_name is None:
                types[name] = self._NO_TYPE
            elif types.get(name, type_name) != type_name:
                types[name] = self._NO_TYPE
            else:
                types[name] = type_name

        stack = [root]
        while stack:
            n = stack.pop()
            t = n.type
            if t in ("local_variable_declaration", "field_declaration"):
                type_node = n.child_by_field_name("type")
                for d in n.named_children:
                    if d.type == "variable_declarator":
                        record(d.child_by_field_name("name"),
                               typer(type_node, d.child_by_field_name("value")))
            elif t in ("formal_parameter", "spread_parameter", "resource"):
                record(n.child_by_field_name("name"),
                       typer(n.child_by_field_name("type"),
                                       n.child_by_field_name("value")))
            elif t == "enhanced_for_statement":
                # `value` is the iterable, not an initializer.
                record(n.child_by_field_name("name"),
                       typer(n.child_by_field_name("type")))
            elif t == "catch_formal_parameter":
                # a catch parameter is a Throwable (JLS 14.20); a multi-catch one is typed by the lub,
                # of which Throwable is the part known here
                ctype = next((c for c in n.children if c.type == "catch_type"), None)
                parts = [c for c in (ctype.named_children if ctype is not None else ())]
                name = next((c for c in n.children if c.type == "identifier"), None)
                record(name, typer(parts[0]) if len(parts) == 1 else "Throwable")
            elif t == "instanceof_expression" and n.child_by_field_name("name") is not None:
                # `o instanceof HttpServletRequest r`: r has the pattern's type
                record(n.child_by_field_name("name"), typer(n.child_by_field_name("right")))
            elif t == "record_pattern_component" and len(n.named_children) == 2 \
                    and n.named_children[1].type == "identifier":
                record(n.named_children[1], typer(n.named_children[0]))
            elif t == "inferred_parameters":
                for p in n.named_children:
                    record(p, None)
            elif t == "lambda_expression":
                params = n.child_by_field_name("parameters")
                if params is not None and params.type == "identifier":
                    record(params, None)
            if t == "class_body":
                continue  # a nested class's names are not in scope here
            stack.extend(n.named_children)
        return types

    def _method_var_types(self, method_node: TSNode) -> Dict[str, str]:
        """Field types of the enclosing class, overridden by the method's own
        parameters and locals."""
        types = dict(self._field_types)
        declared = self._declared_types(method_node)
        self._method_locals = set(declared)
        types.update(declared)
        types = {k: v for k, v in types.items() if v}
        # A `var` typed by its initializer call may need another local's type (`var c = ...;
        # var st = c.createStatement();`): settle the locals' types in rounds over the method.
        saved = self._var_types
        for _ in range(4):
            self._var_types = types
            again = dict(self._field_types)
            again.update(self._declared_types(method_node))
            again = {k: v for k, v in again.items() if v}
            if again == types:
                break
            types = again
        self._var_types = saved
        self._exact_vars = self._exactly_typed_locals(method_node, types)
        self._type_vars = self._class_type_vars | self._type_params(method_node)
        static = dict(self._field_static_types)
        static.update(self._declared_types(method_node, self._static_type))
        self._static_types = {k: v for k, v in static.items() if v}
        return types

    # -- static types (overload resolution) ----------------------------------

    _PRIMITIVE_NODES = ("integral_type", "floating_point_type", "boolean_type")

    def _type_params(self, decl: Optional[TSNode]) -> set:
        """Names of the type parameters a class / method declares (`<T>`)."""
        tps = decl.child_by_field_name("type_parameters") if decl is not None else None
        out = set()
        for tp in (tps.named_children if tps is not None else ()):
            ident = next((c for c in tp.named_children if c.type in ("type_identifier", "identifier")), None)
            if ident is not None:
                out.add(self._get_text(ident))
        return out

    def _static_type(self, type_node: Optional[TSNode], value: Optional[TSNode] = None) -> Optional[str]:
        """A declared type as overload resolution needs it: primitives
        (`int`), arrays (`byte[]`), classes without generics or package; a
        type variable (`T`) or an inferred `var` without evidence is None."""
        if type_node is None:
            return None
        if type_node.type in self._PRIMITIVE_NODES:
            return self._get_text(type_node)
        if type_node.type == "array_type":
            elem = self._static_type(type_node.child_by_field_name("element"))
            dims = type_node.child_by_field_name("dimensions")
            n = self._get_text(dims).count("[") if dims is not None else 1
            return elem + "[]" * n if elem else None
        name = self._type_name(type_node, value)
        if name == "var" or name in getattr(self, "_type_vars", ()):
            return None
        return name


    def _exactly_typed_locals(self, method_node: TSNode, types: Dict[str, str]) -> set:
        """Locals declared `T x = new T(...)` (or `var x = new T(...)`) and never
        re-assigned in the method: their runtime class is exactly T."""
        created, assigned = set(), set()
        for n in self._descendants(method_node, stop=("class_body",)):
            if n.type == "variable_declarator":
                value = n.child_by_field_name("value")
                name = self._get_text(n.child_by_field_name("name"))
                if (value is not None and value.type == "object_creation_expression"
                        and n.parent is not None and n.parent.type == "local_variable_declaration"
                        and self._type_name(value.child_by_field_name("type")) == types.get(name)):
                    created.add(name)
            elif n.type in ("assignment_expression", "update_expression"):
                left = n.child_by_field_name("left")
                if left is not None:
                    assigned.add(self._get_text(left))
        return created - assigned

    def _receiver_type(self, call_node: Optional[TSNode]) -> Optional[str]:
        """Declared type of the object a call is made on (`b` or `this.b` in
        `b.parse(x)`), if the frontend knows it."""
        if call_node is None:
            return None
        cast = self._receiver_cast_type(call_node)
        if cast:
            return cast                      # `((HttpServletRequest) req).getHeader(h)`
        obj = self._call_object(call_node)
        if obj is not None and obj.type in ("string_literal", "text_block"):
            return "String"                  # `"a,b".split(sep)`
        if obj is None or obj.type == "this":
            # `m(x)` / `this.m(x)` calling a method this class declares.
            name = call_node.child_by_field_name("name")
            if name is not None and self._get_text(name) in self._class_methods:
                return self._current_class
            return None
        if obj.type == "identifier":
            return self._var_types.get(self._get_text(obj))
        if obj.type == "field_access":
            target = obj.child_by_field_name("object")
            if target is not None and target.type == "this":
                return self._field_types.get(self._get_text(obj.child_by_field_name("field"))) or None
        if obj.type == "method_invocation":
            return self._call_result_type(obj)
        if obj.type == "object_creation_expression":
            return self._type_name(obj.child_by_field_name("type"))
        return None

    def _call_result_type(self, call_node: TSNode) -> Optional[str]:
        """Declared type a documented API call returns (`JAVA_RETURN_TYPES`), so the next call of
        a chain has a receiver type."""
        name = call_node.child_by_field_name("name")
        obj = self._call_object(call_node)
        if name is None:
            return None
        if obj is None or obj.type == "this":
            # `getConn()` / `this.getConn()`: the class's own method, or one inherited from a
            # library base (`getJdbcTemplate()` in a JdbcDaoSupport)
            own = self._own_method_type(self._get_text(name))
            if own is not None or obj is None:
                return own
        cast = self._receiver_cast_type(call_node)
        if cast:
            owner = cast
        elif obj.type == "identifier":
            text = self._get_text(obj)
            owner = self._var_types.get(text) or (text if text[:1].isupper() else None)
        elif obj.type == "field_access" and _QUALIFIED_CLASS.match(self._dotted_text(obj)):
            owner = self._dotted_text(obj).rsplit(".", 1)[-1]       # `java.sql.DriverManager.getConnection()`
        elif obj.type == "this":
            owner = "Object"                                         # `this.getClass()`
        elif obj.type == "field_access" and (obj.child_by_field_name("object") or obj).type == "this":
            owner = self._field_types.get(self._get_text(obj.child_by_field_name("field"))) or None
        elif obj.type == "method_invocation":
            owner = self._call_result_type(obj)
        elif obj.type == "object_creation_expression":
            owner = self._type_name(obj.child_by_field_name("type"))
        else:
            owner = None
        qualified = JAVA_RETURN_TYPES.get(f"{owner}.{self._get_text(name)}") if owner else None
        if qualified is None and owner and getattr(self, "project_classes", None):
            # a class another file of the project declares (`java_project_types`, directory scans)
            from frame.sil.java_project_types import return_type
            found = return_type(self.project_classes, owner.split("<", 1)[0].rsplit(".", 1)[-1],
                                self._get_text(name), JAVA_RETURN_TYPES)
            if found:
                return self._implicit_import(found) if "." in found else found
        return self._implicit_import(qualified) if qualified else None

    def _own_method_type(self, method: str) -> Optional[str]:
        """The class an unqualified call of `method` returns: the declared return type of the
        class's own method (one type across its overloads), else the documented return type
        (`[return_types]`) of the method on a declared library supertype or one of its
        documented supertypes. Primitives, arrays and type variables are no class."""
        if method in self._class_methods:
            returns = self._class_method_returns.get(method) or set()
            t = next(iter(returns)) if len(returns) == 1 else None
            return t if t and t[:1].isupper() and not t.endswith("]") else None
        seen: List[str] = []
        todo = list(self._class_supers)
        while todo:
            base = todo.pop(0)
            if base in seen:
                continue
            seen.append(base)
            qualified = JAVA_RETURN_TYPES.get(f"{base}.{method}")
            if qualified:
                return self._implicit_import(qualified)
            todo.extend(JAVA_SUPERTYPES.get(base, ()))
        return None

    def _implicit_import(self, qualified: str) -> str:
        """The simple name of a documented return type, made resolvable to its canonical name
        (the file need not import a type it only reaches through a chain)."""
        parts = qualified.split(".")
        first_class = next((i for i, p in enumerate(parts) if p[:1].isupper()), len(parts) - 1)
        outer = parts[first_class]
        simple = ".".join(parts[first_class:])          # `HttpRequest.Builder` keeps its outer class
        if outer in self._imports.names or outer in self._local_types:
            return simple
        if qualified.startswith(JAKARTA_MIGRATED) and any(
                v.startswith("jakarta.") for v in self._imports.names.values()):
            qualified = "jakarta." + qualified[len("javax."):]
            parts = qualified.split(".")
        self._imports.names[outer] = ".".join(parts[:first_class + 1])
        return simple

    def _hoist_creation_receiver(self, call_node: TSNode, loc: Location) -> Tuple[List[Instr], str]:
        """`new ProcessBuilder(cmd).start()`: the creation is a call of its own (a sink in its own
        right), bound to a temporary that the method is then called on. Without this the whole
        creation text became the method's name and neither call was analysed."""
        name = self._get_method_name(call_node)
        obj = self._call_object(call_node)
        method = call_node.child_by_field_name("name")
        if obj is not None and obj.type == "object_creation_expression" and method is not None:
            tmp = f"$new{self._ident_counter}"
            self._ident_counter += 1
            # `new File(userName).getName()` is the base-name idiom: the path is cut down to its
            # last element, so the constructor is not a path sink here.
            basename = (self._get_text(method) == "getName"
                        and self._type_name(obj.child_by_field_name("type")) == "File")
            return (self._translate_object_creation_assignment(tmp, obj, loc, sink=not basename),
                    f"{tmp}.{self._get_text(method)}")
        if obj is not None and obj.type == "method_invocation" and method is not None:
            pre: List[Instr] = []
            root = self._builder_chain_root(obj, loc, pre)
            if root is not None:
                # `sb.append(a).append(b).toString()`: every link acts on the one builder.
                return pre, f"{root}.{self._get_text(method)}"
            # `em.createQuery(q).getResultList()`, `http.get().uri(url)`: the outer call keeps
            # its textual name; the inner call is analysed as a call of its own so its
            # arguments reach its own sink / source / project callee.
            tmp = f"$ch{self._ident_counter}"
            self._ident_counter += 1
            inner = self._translate_call_assignment(tmp, obj, loc)
            if not self._chain_keyed(name) and (
                    self._lookup_spec(name, call_node) is None or self._call_result_type(obj) is not None):
                # No spec is keyed on the chain's text: the outer call is made on the inner
                # call's RESULT, so its taint (a source such as `uriInfo.getQueryParameters()`)
                # reaches the outer call's result by the ordinary receiver rule.
                return inner, f"{tmp}.{self._get_text(method)}"
            return inner, name
        return [], name

    def _chain_keyed(self, name: str) -> bool:
        """True when a spec is keyed on the CHAIN's own text (`getWriter().println`,
        `Runtime.getRuntime().exec`): then the call keeps that name. Any other chain call is
        made on the inner call's result."""
        parts = name.split(".")
        return any("(" in ".".join(parts[i:]) and ".".join(parts[i:]) in self.specs
                   for i in range(len(parts)))

    # Methods that return the receiver (or a view of it), so a chain of them is a sequence of
    # calls on the first receiver.
    _BUILDER_METHODS = JAVA_BUILDER_SELF_METHODS       # java-types.toml [builders]
    _BUILDER_TYPES = JAVA_BUILDER_TYPES

    def _builder_chain_root(self, node: TSNode, loc: Location, pre: List[Instr]) -> Optional[str]:
        """For `root.append(a).append(b)` (node = the chain up to the last builder call) where root
        is a StringBuilder/StringBuffer variable or `new StringBuilder(..)`: emit each link as a
        call on the root into `pre` and return the root's name; None if this is not such a chain."""
        links: List[TSNode] = []
        cur = node
        while cur is not None and cur.type == "method_invocation":
            nm = cur.child_by_field_name("name")
            if nm is None or self._get_text(nm) not in self._BUILDER_METHODS:
                return None
            links.append(cur)
            cur = cur.child_by_field_name("object")
        if cur is None:
            return None
        if cur.type == "identifier" and self._var_types.get(self._get_text(cur)) in self._BUILDER_TYPES:
            root = self._get_text(cur)
        elif cur.type == "object_creation_expression" and \
                self._type_name(cur.child_by_field_name("type")) in self._BUILDER_TYPES:
            root = f"$new{self._ident_counter}"
            self._ident_counter += 1
            pre.extend(self._translate_object_creation_assignment(root, cur, loc))
        else:
            return None
        for link in reversed(links):
            name = self._get_text(link.child_by_field_name("name"))
            args = self._get_method_args(link)
            hoisted, args_exp = self._translate_args(args, loc)
            pre.extend(hoisted)
            pre.append(Call(loc=loc, ret=None, func=ExpConst.string(f"{root}.{name}"), args=args_exp,
                            receiver_type=self._var_types.get(root) or "StringBuilder"))
        return root

    def _callee_class(self, call_node: Optional[TSNode]) -> Optional[str]:
        """The class a call's method belongs to: the receiver's declared type, a class name
        used as a qualifier (`Shell.run(x)`: an identifier that is no variable and starts upper
        case), or this class for `m(x)` / `this.m(x)` (which may be inherited)."""
        if call_node is None:
            return None
        cast = self._receiver_cast_type(call_node)
        if cast:
            return cast
        obj = self._call_object(call_node)
        if obj is None:
            # `run(x)` with `import static a.B.run`: the method belongs to B unless this class declares one
            name = self._get_text(call_node.child_by_field_name("name"))
            if name not in self._class_methods:
                if name in self._static_members:
                    return self._static_members[name]
                if len(self._static_star) == 1:
                    return self._static_star[0]
        if obj is None or obj.type == "this":
            return self._current_class
        if obj.type == "identifier":
            name = self._get_text(obj)
            if name in self._var_types:
                return self._var_types[name]
            return name if name[:1].isupper() else None
        if obj.type == "field_access":
            target = obj.child_by_field_name("object")
            if target is not None and target.type == "this":
                return self._field_types.get(self._get_text(obj.child_by_field_name("field"))) or None
            return None
        if obj.type == "object_creation_expression":
            return self._type_name(obj.child_by_field_name("type"))
        return None

    def _receiver_exact(self, call_node: Optional[TSNode]) -> bool:
        obj = call_node.child_by_field_name("object") if call_node is not None else None
        while obj is not None and obj.type == "parenthesized_expression" and obj.named_children:
            obj = obj.named_children[0]
        if obj is not None and obj.type == "object_creation_expression":
            return True                                   # `new T().m()`: its class is exactly T
        return obj is not None and obj.type == "identifier" and self._get_text(obj) in self._exact_vars

    def _lookup_spec(self, method_name: str, call_node: Optional[TSNode] = None) -> Optional[ProcSpec]:
        """
        Flexible spec lookup that tries multiple matching strategies:
        0. The receiver's declared type (`DocumentBuilder b; b.parse` ->
           documentBuilder.parse), see java_specs.type_spec_receivers
        1. Full method name (e.g., statement.executeUpdate)
        2. Just the method name (e.g., executeUpdate)
        3. Common object patterns (request., response., etc.)
        """
        recv_type = self._receiver_type(call_node)
        if call_node is not None and self._receiver_tag(call_node) == "hardened" \
                and method_name.rsplit(".", 1)[-1] in self._TAG_SENSITIVE["hardened"]:
            return None
        if recv_type and recv_type == self._current_class and (
                '.' not in method_name or method_name.startswith("this.")):
            return None  # the class's own method: its body is analysed instead
        # A receiver of one of the project's own classes (`service.search(q)`), or a class that is
        # not what a bare method name (`search`, `execute`, `evaluate`) is about, is not that
        # library API: only a spec keyed on the type or on the exact written name applies.
        method = method_name.rsplit(".", 1)[-1]
        for key in self._value_keys(call_node):         # `response.getWriter().println(x)`
            spec = self.specs.get(f"{key}.{method}")
            if spec is not None:
                return spec
        vetoed = self._name_spec_vetoed(method_name, recv_type)
        by_name = (lambda: self.specs.get(method_name)) if vetoed \
            else (lambda: self._lookup_spec_by_name(method_name))
        if recv_type and '.' in method_name:
            return typed_spec_lookup(self.specs, recv_type, method_name,
                                     self._receiver_exact(call_node),
                                     by_name, self._type_receivers)
        return by_name()

    def _caught_types(self, root: TSNode) -> set:
        """The types the file names in a `catch` clause: each is a Throwable (JLS 14.20), so a
        call on a value of one (`e.printStackTrace()`) finds the rows written on Throwable even
        when the supertype table does not list the type."""
        out: set = set()
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "catch_type":
                for t in n.named_children:
                    base = t.named_children[0] if t.type == "generic_type" and t.named_children else t
                    out.add(self._get_text(base).rsplit(".", 1)[-1])
                continue
            stack.extend(n.children)
        return out

    def _type_receivers(self, type_name: str) -> tuple:
        """`type_spec_receivers`, plus Throwable's rows for a type the file catches."""
        return _receivers_with_caught(type_name, getattr(self, "_throwable_types", ()))

    def _value_keys(self, call_node: Optional[TSNode]) -> List[str]:
        """Spec keys for a receiver that is the value a typed call made (`response.getWriter()`, or
        a local bound to it on every assignment): `ServletResponse.getWriter()` for each spec
        receiver of the call's type, so a row names that value, not every PrintWriter."""
        obj = call_node.child_by_field_name("object") if call_node is not None else None
        made = None
        if obj is not None and obj.type == "method_invocation":
            name = obj.child_by_field_name("name")
            owner = self._receiver_type(obj)
            made = (owner, self._get_text(name)) if owner and name is not None else None
        elif obj is not None and obj.type == "identifier":
            held = self._var_chains.get(self._get_text(obj))
            made = next(iter(held)) if held and len(held) == 1 and None not in held else None
        if made is None:
            return []
        owner, method = made
        return [f"{r}.{method}()" for r in self._type_receivers(owner.split("<", 1)[0].rsplit(".", 1)[-1])]

    def _note_binding(self, target: str, call_node: Optional[TSNode]) -> None:
        """What `target` is bound to: the typed call that made it, or None (anything else)."""
        made = None
        if call_node is not None and call_node.type == "method_invocation":
            name = call_node.child_by_field_name("name")
            owner = self._receiver_type(call_node)
            made = (owner, self._get_text(name)) if owner and name is not None else None
        self._var_chains.setdefault(target, set()).add(made)

    def _name_spec_vetoed(self, method_name: str, recv_type: Optional[str]) -> bool:
        """The receiver's type is known and is not what a bare-name spec (`search`, `execute`) is
        about: that call is a project method or another library's method of the same name. Only a
        spec keyed on the type applies (the caller already tried those)."""
        if '.' not in method_name:
            return False
        return bool(recv_type and self._is_project_type(recv_type))

    def _set_neutral_spec(self, call: Call, call_node: TSNode, method_name: str, nargs: int) -> None:
        """A configured deserialiser's call is neutral for good (`pack_spec`, ahead of any pack rule);
        a call whose bare-name library spec is vetoed gets the neutral spec only if no pack rule
        claims it (`neutral_spec`, applied after the packs)."""
        spec = self._neutral_spec(call_node, method_name, nargs)
        if spec is None:
            return
        if self._receiver_tag(call_node) == "hardened":
            call.pack_spec = spec
        else:
            call.neutral_spec = spec

    def _apply_neutral_specs(self, program: Program) -> None:
        for proc in program.procedures.values():
            for node in proc.nodes.values():
                for instr in node.instrs:
                    spec = getattr(instr, "neutral_spec", None)
                    if spec is not None and getattr(instr, "pack_spec", None) is None:
                        instr.pack_spec = spec

    def _neutral_spec(self, call_node: TSNode, method_name: str, nargs: int) -> Optional[ProcSpec]:
        """For a call whose bare-name spec is vetoed and that has no spec of its own: a spec that
        is neither source nor sink and keeps the default argument / receiver -> result flow, set on
        the Call so the translator's own name lookup cannot turn it into a sink either."""
        recv_type = self._receiver_type(call_node)
        if self._receiver_tag(call_node) == "hardened" \
                and method_name.rsplit(".", 1)[-1] in self._TAG_SENSITIVE["hardened"]:
            return ProcSpec(taint_propagates=list(range(nargs)), taint_from_receiver=True,
                            description="deserialiser configured with a type allow-list / safe constructor")
        if not self._name_spec_vetoed(method_name, recv_type):
            return None
        if self._lookup_spec(method_name, call_node) is not None \
                or self._lookup_spec_by_name(method_name) is None:
            return None
        return ProcSpec(taint_propagates=list(range(nargs)), taint_from_receiver=True,
                        description="project / non-matching receiver: no library spec")

    # -- configured receivers (hardened / polymorphic deserialisers) ----------------------------

    def _collect_receiver_facts(self, root: TSNode) -> Dict[str, set]:
        """Per variable name: the methods called on it and the text it was initialised with, over the
        whole file, so `xstream.allowTypes(...)` anywhere marks that XStream as configured."""
        facts: Dict[str, set] = {}
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type == "variable_declarator":
                nm, val = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is not None and val is not None:
                    facts.setdefault(self._get_text(nm), set()).add("init:" + self._get_text(val))
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None:
                    lname = self._get_text(left).replace("this.", "")
                    facts.setdefault(lname, set()).add("init:" + self._get_text(right))
            elif n.type == "method_invocation":
                obj, nm = n.child_by_field_name("object"), n.child_by_field_name("name")
                if nm is not None:
                    method = self._get_text(nm)
                    if obj is not None and obj.type in ("identifier", "field_access"):
                        facts.setdefault(self._get_text(obj).replace("this.", ""), set()).add("call:" + method)
                    # `XStream.setupDefaultSecurity(x)`: the argument is configured
                    if method in parser_hardening().xstream_hardening:
                        for a in self._get_method_args(n):
                            if a.type == "identifier":
                                facts.setdefault(self._get_text(a), set()).add("call:" + method)
            stack.extend(n.children)
        return facts

    def _receiver_tag(self, call_node: Optional[TSNode]) -> Optional[str]:
        """`hardened` for an XStream with a type allow-list / a SnakeYAML `Yaml(new SafeConstructor())`,
        `polymorphic` for a Jackson ObjectMapper with default typing; else None. The types and
        methods are `specs/data/parser-hardening.toml` `[deserialization]`."""
        if call_node is None:
            return None
        obj = call_node.child_by_field_name("object")
        if obj is None or obj.type not in ("identifier", "field_access"):
            return None
        name = self._get_text(obj).replace("this.", "")
        facts = self._receiver_facts.get(name, set())
        typ = self._receiver_type(call_node)
        h = parser_hardening()
        if typ == h.xstream_type and any(m in f for m in h.xstream_hardening for f in facts):
            return "hardened"
        if typ == h.yaml_type and any(f.startswith("init:") and any(c in f for c in h.yaml_safe_constructors)
                                      for f in facts):
            return "hardened"
        if typ == h.jackson_type and any(
                (f.startswith("call:") and f[5:] in h.jackson_polymorphic)
                or (f.startswith("init:") and any(m in f for m in h.jackson_polymorphic)) for f in facts):
            return "polymorphic"
        return None

    # The methods each tag affects (parser-hardening.toml [deserialization.*] methods).
    _TAG_SENSITIVE = {"hardened": parser_hardening().xstream_methods | parser_hardening().yaml_methods,
                      "polymorphic": parser_hardening().jackson_methods}

    def _tag_sinks(self, call_node: TSNode, method_name: str, args_exp: list, loc: Location) -> List[Instr]:
        """A Jackson mapper with default typing instantiates whatever class the JSON names."""
        if self._receiver_tag(call_node) == "polymorphic" and args_exp \
                and method_name.rsplit(".", 1)[-1] in self._TAG_SENSITIVE["polymorphic"]:
            return [TaintSink(loc=loc, exp=args_exp[0][0], kind=SinkKind.DESERIALIZATION,
                              description="Jackson with default typing instantiates the class the JSON names",
                              receiver=self._call_receiver(method_name))]
        return []

    def _is_project_type(self, type_name: str) -> bool:
        """True when `type_name` is known to be one of this project's own classes: declared in
        this file, or neither imported nor java.lang and no wildcard import could supply it (same
        package), or imported from a package sharing this file's package root. A type that might
        come from a library (wildcard imports, any other import) is not."""
        simple = type_name.rsplit(".", 1)[-1]
        if simple in self._local_types:
            return True
        if simple in JAVA_LANG_TYPES or "." in type_name or simple in self._qualified_names:
            return False
        imported = self._imports.names.get(simple)
        if imported is not None:
            return self._same_project_package(imported.rsplit(".", 1)[0])
        if self._spec_receivers & (set(type_spec_receivers(simple)) - {"Object"}):
            return False                                   # a library type the specs know by name (every class is an Object)
        return not self._imports.wildcards or all(
            self._same_project_package(w) for w in self._imports.wildcards)

    def _same_project_package(self, package: str) -> bool:
        own = self._package.split(".") if self._package else []
        other = package.removesuffix(".*").split(".")
        if len(own) < 2 or len(other) < 2:
            return False
        shared = 0
        for a, b in zip(own, other):
            if a != b:
                break
            shared += 1
        return shared >= (3 if own[0] in UMBRELLA_PACKAGE_ROOTS else 2)

    def _lookup_spec_by_name(self, method_name: str) -> Optional[ProcSpec]:
        """Name-based lookup (receiver type unknown, or no typed spec). The written name finds a
        source or sink only when it names a class (`Runtime.getRuntime().exec`, `Paths.get`,
        `new File`, a package-qualified call) or a plain function; a variable's name
        (`documentBuilder.parse`) or a bare method name on any receiver finds at most a
        propagator or sanitizer."""
        spec = self.specs.get(method_name) or self.specs.get(_without_package(method_name))
        if spec and (_names_a_class(method_name) or not _source_or_sink(spec)):
            return spec
        return None                      # a method name alone names no library row

    def _translate_call_assignment(
        self,
        target: str,
        call_node: TSNode,
        loc: Location
    ) -> List[Instr]:
        """Translate: target = method(args)"""
        instrs = []

        pre, method_name = self._hoist_creation_receiver(call_node, loc)
        self._note_binding(target, call_node)
        args = self._get_method_args(call_node)
        instrs, args_exp = self._translate_args(args, loc, via=self._get_method_name(call_node))
        lams = self._last_lambdas
        instrs = pre + instrs
        args_exp = self._argv_views(self._lookup_spec(method_name, call_node), args, args_exp)

        ret_id = self._new_ident(target)

        call_instr = Call(
            loc=loc,
            ret=(ret_id, Typ.unknown_type()),
            func=ExpConst.string(method_name),
            args=args_exp,
            receiver_type=self._receiver_type(call_node),
            receiver_exact=self._receiver_exact(call_node),
            arg_types=[self._arg_type(a) for a in args],
            callee_class=self._callee_class(call_node),
        )
        self._set_neutral_spec(call_instr, call_node, method_name, len(args))
        instrs.append(call_instr)
        instrs.extend(self._invoke_lambdas(lams, method_name, loc))

        instrs.append(Assign(loc=loc, id=PVar(target), exp=ExpVar(ret_id)))
        instrs.extend(self._getter_receiver_flow(target, call_node, loc))

        # Track charAt results for path-sensitive switch analysis
        # Pattern: target = constantString.charAt(N)
        if method_name.endswith('.charAt') and len(args) == 1:
            obj_name = method_name.rsplit('.', 1)[0]
            if obj_name in self._constant_values:
                const_str = self._constant_values[obj_name]
                # Try to get the index as a constant
                arg_text = self._get_text(args[0]) if args else ""
                try:
                    idx = int(arg_text)
                    if 0 <= idx < len(const_str):
                        self._constant_values[target] = const_str[idx]
                except (ValueError, TypeError):
                    pass

        # `v = props.getProperty("key"[, "default"])` after `props.load(...getResourceAsStream("x.properties"))`:
        # the value the project's resource gives (frontends/_java_properties.py), else unknown
        if method_name.endswith('.getProperty') and args and args[0].type == "string_literal":
            entries = self._loaded_properties.get(method_name.rsplit(".", 1)[0])
            key = self._string_literal_value(args[0])
            if entries is not None and key is not None:
                if key in entries:
                    self._constant_values[target] = entries[key]
                elif len(args) == 2 and args[1].type == "string_literal":
                    default = self._string_literal_value(args[1])
                    if default is not None:
                        self._constant_values[target] = default

        # Check specs with flexible lookup
        spec = self._lookup_spec(method_name, call_node)
        if spec and spec.is_taint_source():
            kind = TaintKind(spec.is_source) if spec.is_source in [t.value for t in TaintKind] else TaintKind.USER_INPUT
            instrs.append(TaintSource(loc=loc, var=PVar(target), kind=kind, description=spec.description))

        instrs.extend(self._tag_sinks(call_node, method_name, args_exp, loc))
        if spec and spec.is_taint_sink() and self._sink_applies(spec, args):
            # Special handling for crypto/hash sinks that need algorithm checking
            if spec.algorithm_name_arg is not None:
                algo_instr = self._check_algorithm_sink(spec, args, loc)
                if algo_instr:
                    instrs.append(algo_instr)
            else:
                kind = self._sink_kind(spec, args)
                for arg_idx in spec.sink_args:
                    if arg_idx < len(args):
                        arg_exp = args_exp[arg_idx][0]
                        instrs.append(TaintSink(loc=loc, exp=arg_exp, kind=kind, description=spec.description,
                                                receiver=self._call_receiver(method_name)))

        return instrs

    def _hoist_nested_call(self, node: TSNode) -> Optional[Exp]:
        """A call written inside an expression (`new RedirectView(service.page(next))`,
        `"/a/" + UriUtils.encodePath(x)`) is lowered like `tmp = call` right before the statement
        that uses it, so its spec (source, sink, sanitizer) and, in a project, its callee's
        summary apply. As an ExpCall it was only a name that a few places looked at."""
        if self._current_node is None or self._current_proc is None or not self._in_call_args:
            return None
        key = (node.start_byte, node.end_byte)
        tmp = self._nested_calls.get(key)
        if tmp is None:
            tmp = f"$nc{self._ident_counter}"
            self._ident_counter += 1
            self._nested_calls[key] = tmp
            self._add_instrs(self._translate_call_assignment(tmp, node, self._get_location(node)))
        return ExpVar(PVar(tmp))

    _GETTER = re.compile(r"^(get|is)[A-Z]\w*$")

    def _is_bean_getter(self, call_node: TSNode) -> Optional[str]:
        """`form.getName()`: a no-argument getter called on a local/parameter whose declared type is
        one of the project's own classes. Returns the receiver variable, else None."""
        obj = call_node.child_by_field_name("object")
        name = call_node.child_by_field_name("name")
        if obj is None or name is None or obj.type != "identifier" or self._get_method_args(call_node):
            return None
        var = self._get_text(obj)
        typ = self._var_types.get(var)
        if typ and self._GETTER.match(self._get_text(name)) and self._is_project_type(typ):
            return var
        return None

    def _is_receiver_getter_arg(self, call_node: TSNode) -> bool:
        """`save(file.getOriginalFilename())`: a no-argument getter on a variable, as an argument.
        Inline it has no instruction of its own, so a callee in another file never learns that
        the argument is tainted; lowered to a temporary it is an ordinary call result."""
        obj = call_node.child_by_field_name("object")
        name = call_node.child_by_field_name("name")
        return (obj is not None and name is not None and obj.type == "identifier"
                and not self._get_method_args(call_node) and bool(self._GETTER.match(self._get_text(name))))

    def _getter_receiver_flow(self, target: str, call_node: TSNode, loc: Location) -> List[Instr]:
        """The value a getter returns is state of its receiver. A getter that is resolved to the
        project's own method (a bean bound from the request: @RequestBody / @ModelAttribute / a
        Struts action) is summarised by what its PARAMETERS contribute, which is nothing, so the
        receiver's taint is carried to the result here."""
        var = self._is_bean_getter(call_node)
        if var is None:
            return []
        return [Assign(loc=loc, id=PVar(target),
                       exp=ExpBinOp("+", ExpVar(PVar(target)), ExpVar(PVar(var))))]

    # -- lambdas and method references ------------------------------------------------

    def _lambda_param_nodes(self, node: TSNode) -> List[Tuple[str, Optional[str]]]:
        """(name, written type or None) of a lambda's parameters."""
        params = node.child_by_field_name("parameters")
        out: List[Tuple[str, Optional[str]]] = []
        if params is None:
            return out
        if params.type == "identifier":
            out.append((self._get_text(params), None))
        elif params.type == "inferred_parameters":
            out += [(self._get_text(c), None) for c in params.named_children if c.type == "identifier"]
        else:
            for c in params.named_children:
                if c.type in ("formal_parameter", "spread_parameter"):
                    nm = c.child_by_field_name("name")
                    tn = c.child_by_field_name("type")
                    if nm is not None:
                        out.append((self._get_text(nm), self._type_name(tn) if tn is not None else None))
        return out

    def _file_packs(self) -> list:
        """The Java packs this file's imports select (a pack without detect imports always applies):
        the frontend-time kinds (annotated queries, required flags, disabled protections, handler
        returns, injected fields) are read from these."""
        packs = self.packs if self.packs is not None else default_packs()
        values = list(self._imports.names.values()) + list(self._imports.wildcards)
        return [p for p in packs.for_language("java")
                if not p.detect_imports or any(v.startswith(pre) for v in values for pre in p.detect_imports)]

    def _synthetic_sink(self, program: Program, kind: str, description: str) -> str:
        """The name of a synthetic usage sink of `kind` (a pack finding with no call to carry it)."""
        name = f"<pack-finding:{kind}>"
        if name not in program.library_specs:
            program.library_specs[name] = ProcSpec(is_sink=kind, sink_args=[], description=description)
        return name

    def _framework_lambda_types(self, via: str) -> Tuple[str, ...]:
        """Qualified parameter types for a lambda handed to this registration call: the
        `[[lambda_handler]]` of a Java pack whose method is the call's last name part (with a
        receiver where it says `qualified`) and whose imports (its own, else the pack's
        detect.imports) the file imports one of."""
        values = list(self._imports.names.values()) + list(self._imports.wildcards)
        method, qualified = via.rsplit(".", 1)[-1], "." in via
        packs = self.packs if self.packs is not None else default_packs()
        for pack in packs.for_language("java"):
            for handler in pack.lambda_handlers:
                if method not in handler.methods or (handler.qualified and not qualified):
                    continue
                prefixes = handler.imports or pack.detect_imports
                if any(v.startswith(pre) for v in values for pre in prefixes):
                    return tuple(handler.param_types)
        return ()

    def _lower_lambda(self, node: TSNode, via: str) -> str:
        """A lambda is a procedure of its own (handlers are lambdas in Spark, Javalin, Vert.x, ...):
        its parameters are typed from the registration it is passed to, `registered_via` names that
        call, and the enclosing method's variables it reads are recorded as `captures`."""
        cached = self._lambda_names.get(node.id)
        if cached is not None:
            return cached
        program = self._program
        row, col = node.start_point
        cls = self._current_class or ""
        name = f"{cls}.lambda@{row + 1}_{col}"
        self._lambda_names[node.id] = name
        pnodes = self._lambda_param_nodes(node)
        inferred = self._framework_lambda_types(via)
        if inferred:
            self._handler_lambdas.add(name)
        outer_types = dict(self._var_types)
        params: List[Tuple[PVar, Typ]] = []
        proc = Procedure(name=name, params=params, ret_type=Typ.unknown_type(),
                         loc=self._get_location(node), is_method=False)
        proc.class_name = cls or None
        proc.registered_via.append(via)
        proc.span = (node.start_byte, node.end_byte)
        proc.end_line = node.end_point[0] + 1
        local_types = dict(outer_types)
        for i, (pname, written) in enumerate(pnodes):
            params.append((PVar(pname), Typ.unknown_type()))
            local_types.pop(pname, None)
            qualified = None
            if written is None and i < len(inferred):
                qualified = inferred[i]
            if written:
                proc.param_types[pname] = written
                local_types[pname] = written
            elif qualified:
                simple = self._implicit_import(qualified)
                if self._imports.names.get(simple) == qualified:
                    proc.param_types[pname] = simple
                    local_types[pname] = simple
                else:                                   # the simple name means another type here
                    proc.param_types[pname] = qualified
                    local_types[pname] = simple
        body = node.child_by_field_name("body")
        own = {p.name for p, _ in params}
        enclosing = set(self._current_proc.param_types) | {p.name for p, _ in self._current_proc.params} \
            if self._current_proc is not None else set()
        enclosing |= set(outer_types)
        if body is not None:
            proc.captures = sorted((enclosing - own) & self._identifiers_in(body))
        saved = (self._current_proc, self._current_node, self._node_counter, self._var_types,
                 self._constant_values, self._loaded_properties, self._in_call_args)
        parent_proc = self._current_proc
        if parent_proc is not None:
            self._lambda_parents.append((proc, parent_proc))        # linked by final name later
        self._current_proc = proc
        self._node_counter = 0
        self._var_types = local_types
        self._var_chains = {}
        self._constant_values = {}
        self._loaded_properties = self._properties_loads(node)
        self._in_call_args = False
        entry = proc.new_node(NodeKind.ENTRY)
        proc.add_node(entry)
        proc.entry_node = entry.id
        self._current_node = entry
        if body is not None:
            if body.type == "block":
                self._translate_block(body)
            else:
                self._translate_lambda_value(body)
        exit_node = proc.new_node(NodeKind.EXIT)
        proc.add_node(exit_node)
        proc.exit_node = exit_node.id
        if self._current_node:
            proc.connect(self._current_node.id, exit_node.id)
        (self._current_proc, self._current_node, self._node_counter, self._var_types,
         self._constant_values, self._loaded_properties, self._in_call_args) = saved
        program.add_procedure(proc)
        return name

    _IDENT = re.compile(r"^[A-Za-z_$][\w$]*$")

    def _invoke_lambdas(self, lams: List[Tuple[str, TSNode]], call_name: str, loc: Location) -> List[Instr]:
        out: List[Instr] = []
        for lam, node in lams:
            if node.type == "method_reference":
                out.extend(self._invoke_method_reference(node, call_name, loc))
            else:
                out.extend(self._invoke_lambda(lam, node, call_name, loc))
        return out

    def _invoke_method_reference(self, node: TSNode, via: str, loc: Location) -> List[Instr]:
        """A method reference handed to a call (`names.forEach(this::run)`,
        `Optional.ofNullable(n).map(repo::find)`) is invoked by whatever receives it, like a lambda:
        the referenced method is called with what the receiver holds. `this::m` (or `C::m` for a
        static method of the current class C) calls the class's method, `v::m` calls m on the
        variable v. A reference whose head is another type (`String::trim` is `s.trim()`,
        `String::valueOf` is `String.valueOf(s)`) or a constructor (`C::new`) is not lowered: the
        written form does not say which."""
        kids = [c for c in node.children if c.type != "::"]
        if len(kids) != 2 or kids[1].type != "identifier":
            return []
        head, method = kids[0], self._get_text(kids[1])
        text = self._get_text(head)
        if head.type == "this" or (text == self._current_class and method in self._static_methods):
            func, owner = f"this.{method}", self._current_class
        elif head.type == "identifier" and (text in self._method_locals or text in self._field_types
                                            or text in self._var_types) and text != self._current_class:
            func, owner = f"{text}.{method}", self._var_types.get(text)
        else:
            return []
        recv = via.rsplit(".", 1)[0] if "." in via else ""
        args = [(ExpVar(PVar(recv)), Typ.unknown_type())] if recv and self._IDENT.match(recv) else []
        return [Call(loc=loc, ret=None, func=ExpConst.string(func), args=args,
                     receiver_type=owner if head.type != "this" else None,
                     callee_class=owner, arg_types=[None] * len(args))]

    def _invoke_lambda(self, lam: str, node: TSNode, via: str, loc: Location) -> List[Instr]:
        """A lambda handed to a call (`pool.submit(() -> run(v))`, `names.forEach(n -> run(n))`)
        is invoked by whatever receives it, so the file's analysis sees a call: the variables it
        captures reach its body, and a receiver collection (`names`) is what its parameter holds.
        A framework handler (`get("/x", (req, res) -> ...)`) is called by the framework instead."""
        if lam in self._handler_lambdas:
            return []
        recv = via.rsplit(".", 1)[0] if "." in via else ""
        args = []
        if recv and self._IDENT.match(recv) and self._lambda_param_nodes(node):
            args = [(ExpVar(PVar(recv)), Typ.unknown_type())]
        return [self._lambda_call(lam, args, loc)]

    def _lambda_call(self, lam: str, args: list, loc: Location) -> Call:
        """The call that runs lambda `lam` of this class: `this.lambda@R_C(...)`, which the
        translator resolves like a method call on the class."""
        proc = self._program.procedures.get(lam)
        if proc is not None:
            proc.is_method = True
        return Call(loc=loc, ret=None, func=ExpConst.string("this." + lam.rsplit(".", 1)[-1]), args=args)

    def _lower_anonymous_class(self, creation: TSNode, loc: Location) -> List[Instr]:
        """`new Runnable() { public void run() { ... } }`: each method of the anonymous class body is
        a procedure of its own (like a lambda; the enclosing variables it reads are captures), and
        creating the object is where the file's analysis sees it called."""
        body = next((c for c in creation.children if c.type == "class_body"), None)
        if body is None:
            return []
        type_name = self._get_text(creation.child_by_field_name("type"))
        out: List[Instr] = []
        for m in body.named_children:
            if m.type == "method_declaration" and m.child_by_field_name("body") is not None:
                name = self._lower_lambda(m, f"new {type_name}")
                out.append(self._lambda_call(name, [], loc))
        return out

    def _translate_lambda_value(self, expr: TSNode) -> None:
        """`ctx -> service.find(ctx.param("id"))`: the expression is the lambda's result."""
        loc = self._get_location(expr)
        if expr.type in ("method_invocation", "object_creation_expression"):
            tmp = f"$ret{self._ident_counter}"
            self._ident_counter += 1
            if expr.type == "method_invocation":
                self._add_instrs(self._translate_call_assignment(tmp, expr, loc))
            else:
                self._add_instrs(self._translate_object_creation_assignment(tmp, expr, loc))
            self._add_instrs(self._handler_return_sinks(expr, loc))
            self._add_instr(Return(loc=loc, value=ExpVar(PVar(tmp))))
        else:
            self._add_instrs(self._handler_return_sinks(expr, loc))
            self._add_instr(Return(loc=loc, value=self._translate_expression(expr)))

    def _note_method_reference(self, node: TSNode, via: str) -> None:
        """`router.get("/x").handler(this::show)` / `Handlers::show`: the referenced method of a
        class in this file is registered with that call (resolved when the file is done)."""
        kids = [c for c in node.children if c.type not in ("::",)]
        if len(kids) < 2:
            return
        owner, method = self._get_text(kids[0]), self._get_text(kids[-1])
        self._method_refs.append((self._current_class if owner == "this" else owner, method, via))

    def _apply_method_references(self, program: Program) -> None:
        for owner, method, via in self._method_refs:
            for proc in program.procedures.values():
                if proc.simple_name == method and (owner is None or proc.class_name == owner):
                    if via not in proc.registered_via:
                        proc.registered_via.append(via)

    def _translate_args(self, args: List[TSNode], loc: Location, via: str = ""):
        """Arguments of a call as SIL expressions, plus the instructions that
        must run first. An argument that is itself a call to a taint SOURCE
        (`parse(req.getInputStream())`) is hoisted into a temporary
        (`$a = req.getInputStream(); parse($a)`), so its taint flows through
        the outer call by the ordinary rules -- a propagator propagates it, a
        sanitizer cleans it -- instead of existing only inside an expression
        that nothing but a sink ever looks into."""
        instrs: List[Instr] = []
        exps = []
        lams: List[Tuple[str, TSNode]] = []
        for a in args:
            if a.type == "lambda_expression" and self._program is not None:
                lam = self._lower_lambda(a, via or "<call>")
                exps.append((ExpConst.string(lam), Typ.unknown_type()))
                lams.append((lam, a))
                continue
            if a.type == "object_creation_expression" and self._program is not None:
                instrs.extend(self._lower_anonymous_class(a, loc))
            if a.type == "method_reference":
                self._note_method_reference(a, via or "<call>")
                if self._program is not None:
                    lams.append(("", a))             # run by the call it is passed to (_invoke_lambdas)
            if a.type == "method_invocation":
                spec = self._lookup_spec(self._get_method_name(a), a)
                if (spec is not None and spec.is_taint_source()) or self._is_receiver_getter_arg(a):
                    tmp = f"$arg{self._ident_counter}"
                    self._ident_counter += 1
                    instrs.extend(self._translate_call_assignment(tmp, a, loc))
                    exps.append((ExpVar(PVar(tmp)), Typ.unknown_type()))
                    continue
            outer, self._in_call_args = self._in_call_args, True
            try:
                exps.append((self._translate_expression(a), Typ.unknown_type()))
            finally:
                self._in_call_args = outer
        self._last_lambdas = lams
        return instrs, exps

    def _sink_applies(self, spec: ProcSpec, args: List[TSNode]) -> bool:
        """A spec with `permissive_callback_arg` is a sink only when that
        argument is a callback that accepts everything."""
        idx = spec.permissive_callback_arg
        if idx is None:
            return True
        return idx < len(args) and self._is_permissive_callback(args[idx])

    def _is_permissive_callback(self, node: TSNode, depth: int = 0) -> bool:
        """Does `node` evaluate to a verifier that accepts every input? True for
        a lambda or anonymous class whose boolean result is `true` on every
        return, for a library object documented as permissive, and for a
        local or field initialised with one of those. Anything else (a getter,
        a parameter, a verifier with real logic) is not provably permissive."""
        if node is None or depth > 3:
            return False
        if node.type == "parenthesized_expression" and node.named_child_count == 1:
            return self._is_permissive_callback(node.named_children[0], depth + 1)
        if node.type == "lambda_expression":
            return self._always_returns_true(node.child_by_field_name("body"))
        if node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            type_name = self._get_text(type_node) if type_node else ""
            if type_name.rsplit(".", 1)[-1] in PERMISSIVE_VERIFIERS:
                return True
            body = next((c for c in node.children if c.type == "class_body"), None)
            if body is None:
                return False
            methods = [m for m in body.named_children if m.type == "method_declaration"
                       and m.child_by_field_name("type") is not None
                       and m.child_by_field_name("type").type == "boolean_type"]
            return bool(methods) and all(
                self._always_returns_true(m.child_by_field_name("body")) for m in methods)
        if node.type in ("field_access", "identifier", "scoped_identifier"):
            text = self._get_text(node)
            if text in PERMISSIVE_VERIFIERS or text.split(".", 1)[-1] in PERMISSIVE_VERIFIERS:
                return True
            if node.type == "identifier":
                init = self._find_initializer(node, text)
                return init is not None and self._is_permissive_callback(init, depth + 1)
        return False

    def _always_returns_true(self, body: Optional[TSNode]) -> bool:
        """A lambda / method body whose result is the literal `true` on every
        path: an expression body `true`, or a block with at least one return
        where every return (outside nested classes and lambdas) is `true`."""
        if body is None:
            return False
        if body.type == "true":
            return True
        if body.type != "block":
            return False
        returns = []
        stack = list(body.named_children)
        while stack:
            n = stack.pop()
            if n.type in ("lambda_expression", "class_body"):
                continue
            if n.type == "return_statement":
                returns.append(n)
                continue
            stack.extend(n.named_children)
        return bool(returns) and all(
            r.named_child_count == 1 and r.named_children[0].type == "true"
            for r in returns)

    def _find_initializer(self, use: TSNode, name: str) -> Optional[TSNode]:
        """The initializer of the local variable (enclosing method) or field
        (enclosing class) `name` visible at `use`. A name that is ever
        re-assigned has no single initializer, so None."""
        scope = use.parent
        while scope is not None:
            if scope.type in ("method_declaration", "constructor_declaration"):
                body = self._descendants(scope, stop=("class_body",))
                decls = body
            elif scope.type == "class_body":
                body = self._descendants(scope, stop=())
                decls = [d for f in scope.named_children if f.type == "field_declaration"
                         for d in f.named_children]
            else:
                scope = scope.parent
                continue
            inits = [d.child_by_field_name("value") for d in decls
                     if d.type == "variable_declarator"
                     and self._get_text(d.child_by_field_name("name")) == name]
            if inits:
                reassigned = any(
                    d.type == "assignment_expression"
                    and self._get_text(d.child_by_field_name("left")) in (name, "this." + name)
                    for d in body)
                return None if reassigned or len(inits) > 1 else inits[0]
            if scope.type == "class_body":
                return None
            scope = scope.parent
        return None

    @staticmethod
    def _descendants(root: TSNode, stop: tuple) -> List[TSNode]:
        """All named descendants of `root`, not entering nodes of a `stop` type."""
        out, stack = [], list(root.named_children)
        while stack:
            n = stack.pop()
            out.append(n)
            if n.type not in stop:
                stack.extend(n.named_children)
        return out

    def _string_literal_value(self, node: TSNode) -> Optional[str]:
        text = self._get_text(node)
        if len(text) >= 2 and text[0] == text[-1] == '"' and "\\" not in text:
            return text[1:-1]
        return None

    def _properties_loads(self, node: TSNode) -> Dict[str, Optional[Dict[str, str]]]:
        """`X.load(... getResourceAsStream("name") ...)` in this method's body: X's entries from
        that classpath resource (None if X loads anything else, or two resources)."""
        from ._java_properties import resource
        out: Dict[str, Optional[Dict[str, str]]] = {}
        body = node.child_by_field_name("body") if node is not None else None
        stack = [body] if body is not None else []
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type != "method_invocation":
                continue
            name, obj = n.child_by_field_name("name"), n.child_by_field_name("object")
            if name is None or self._get_text(name) != "load" or obj is None or obj.type != "identifier":
                continue
            recv = self._get_text(obj)
            resources = []
            for d in self._descendants(n.child_by_field_name("arguments"), ()) if n.child_by_field_name("arguments") else []:
                if d.type == "method_invocation" and d.child_by_field_name("name") is not None \
                        and self._get_text(d.child_by_field_name("name")) == "getResourceAsStream":
                    a = d.child_by_field_name("arguments")
                    lits = [c for c in (a.named_children if a else []) if c.type == "string_literal"]
                    if len(lits) == 1:
                        resources.append(self._string_literal_value(lits[0]))
            entries = resource(self._filename, resources[0]) if len(resources) == 1 and resources[0] else None
            out[recv] = entries if recv not in out else None
        return out

    def _check_algorithm_sink(self, spec, args: List[TSNode], loc: Location) -> Optional[Instr]:
        """A call naming its algorithm by string (`algorithm_name_arg`: `MessageDigest.getInstance`,
        `Cipher.getInstance`) is a sink only for a weak one; a name the frontend cannot read (not a
        literal or a known constant) is not reported."""
        pos = spec.algorithm_name_arg
        if pos >= len(args):
            return None
        arg = args[pos]
        if arg.type == "string_literal":
            algo = self._string_literal_value(arg)
        else:
            name = self._get_text(arg).strip()
            algo = self._constant_values.get(name)                          # e.g. from a properties resource
            field = name.removeprefix("this.")
            if algo is None and (self._current_proc is None or (
                    field not in {p.name for p, _ in self._current_proc.params}
                    and field not in self._method_locals)):
                algo = self._class_constants.get(field)                   # a final String field
        if not isinstance(algo, str):
            return None
        why = weak_algorithm(str(spec.is_sink), algo)
        if why is None:
            return None
        kind = resolve_sink_kind(spec.is_sink)
        what = {"hash": "hash algorithm", "cipher": "cipher algorithm", "mode": "cipher mode"}[why]
        cwe = "CWE-328" if why == "hash" else "CWE-327"
        return TaintSink(loc=loc, exp=ExpConst.string(algo.upper()), kind=kind,
                         description=f"Weak {what}: {algo.upper()} ({cwe})")

    def _translate_object_creation_assignment(
        self,
        target: str,
        creation_node: TSNode,
        loc: Location,
        sink: bool = True,
    ) -> List[Instr]:
        """Translate: target = new ClassName(args)"""
        instrs = []

        type_node = creation_node.child_by_field_name("type")
        type_name = self._get_text(type_node) if type_node else "Object"

        args = []
        args_node = creation_node.child_by_field_name("arguments")
        if args_node:
            for child in args_node.children:
                if child.type not in ("(", ")", ",", "line_comment", "block_comment"):
                    args.append(child)

        instrs, args_exp = self._translate_args(args, loc, via=f"new {type_name}")
        instrs.extend(self._lower_anonymous_class(creation_node, loc))

        # Constructor call name (a creation whose own sinks are off is named so no spec matches it)
        constructor_name = f"new {type_name}" if sink else f"new {type_name}$value"

        ret_id = self._new_ident(target)

        call_instr = Call(
            loc=loc,
            ret=(ret_id, Typ.unknown_type()),
            func=ExpConst.string(constructor_name),
            args=args_exp,
            arg_types=[self._arg_type(a) for a in args],   # which constructor (overload resolution)
        )
        instrs.append(call_instr)

        instrs.append(Assign(loc=loc, id=PVar(target), exp=ExpVar(ret_id)))

        # Check specs for constructor sink (e.g., FileOutputStream, File)
        spec = self._lookup_spec(constructor_name) if sink else None
        if spec and spec.is_taint_sink() and self._sink_applies(spec, args):
            kind = resolve_sink_kind(spec.is_sink)
            for arg_idx in spec.sink_args:
                if arg_idx < len(args):
                    arg_exp = args_exp[arg_idx][0]
                    instrs.append(TaintSink(loc=loc, exp=arg_exp, kind=kind, description=spec.description))

        return instrs

    def _translate_method_call(self, call_node: TSNode) -> List[Instr]:
        """Translate standalone method call"""
        instrs = []
        loc = self._get_location(call_node)

        pre, method_name = self._hoist_creation_receiver(call_node, loc)
        instrs.extend(pre)
        args = self._get_method_args(call_node)
        hoisted, args_exp = self._translate_args(args, loc, via=self._get_method_name(call_node))
        lams = self._last_lambdas
        instrs.extend(hoisted)
        args_exp = self._argv_views(self._lookup_spec(method_name, call_node), args, args_exp)

        call_instr = Call(
            loc=loc,
            ret=None,
            func=ExpConst.string(method_name),
            args=args_exp,
            receiver_type=self._receiver_type(call_node),
            receiver_exact=self._receiver_exact(call_node),
            arg_types=[self._arg_type(a) for a in args],
            callee_class=self._callee_class(call_node),
        )
        self._set_neutral_spec(call_instr, call_node, method_name, len(args))
        instrs.append(call_instr)
        instrs.extend(self._invoke_lambdas(lams, method_name, loc))

        # Use flexible spec lookup
        spec = self._lookup_spec(method_name, call_node)
        instrs.extend(self._tag_sinks(call_node, method_name, args_exp, loc))
        if spec and spec.is_taint_sink() and self._sink_applies(spec, args):
            kind = self._sink_kind(spec, args)
            for arg_idx in spec.sink_args:
                if arg_idx < len(args):
                    arg_exp = args_exp[arg_idx][0]
                    instrs.append(TaintSink(loc=loc, exp=arg_exp, kind=kind, description=spec.description,
                                            arg_index=arg_idx, receiver=self._call_receiver(method_name)))

        return instrs

    def _sink_kind(self, spec, args: List[TSNode]) -> "SinkKind":
        """The spec's sink kind, or the one its `kind_by_arg_literal` names for the literal (or
        final String field) the call passes there: `setHeader("Access-Control-Allow-Origin", o)`."""
        by_lit = spec.kind_by_arg_literal
        if by_lit and by_lit["arg"] < len(args):
            arg = args[by_lit["arg"]]
            text = self._string_literal_value(arg) if arg.type == "string_literal" \
                else self._class_constants.get(self._get_text(arg).strip().removeprefix("this."))
            if isinstance(text, str):
                for literal, kind in by_lit["kinds"].items():
                    if literal.lower() == text.strip().lower():
                        return resolve_sink_kind(kind)
        return resolve_sink_kind(spec.is_sink)

    @staticmethod
    def _call_receiver(method_name: str) -> Optional[str]:
        """`builder` for `builder.parse`; None for an unqualified call."""
        return method_name.rsplit('.', 1)[0] if '.' in method_name else None

    def _translate_update(self, node: TSNode) -> None:
        """Translate update expression: i++ or ++i"""
        loc = self._get_location(node)
        for child in node.children:
            if child.type == "identifier":
                var_name = self._get_text(child)
                self._add_instr(Assign(
                    loc=loc,
                    id=PVar(var_name),
                    exp=ExpBinOp("+", ExpVar(PVar(var_name)), ExpConst.integer(1))
                ))
                break

    def _translate_return(self, node: TSNode) -> None:
        """Translate return statement"""
        loc = self._get_location(node)
        value_exp = None

        for child in node.children:
            if child.type not in ("return", ";"):
                plain = self._peel_cast_call(child)
                child = plain if plain is not None else self._peel_cast_chain(child)
                if child.type in ("method_invocation", "object_creation_expression"):
                    # `return f(x)`: lower the call like `tmp = f(x)` so its
                    # spec (source, sink, sanitizer) applies, then return tmp.
                    # As a bare expression the call was never analysed.
                    tmp = f"$ret{self._ident_counter}"
                    self._ident_counter += 1
                    if child.type == "method_invocation":
                        self._add_instrs(self._translate_call_assignment(tmp, child, loc))
                    else:
                        self._add_instrs(self._translate_object_creation_assignment(tmp, child, loc))
                    value_exp = ExpVar(PVar(tmp))
                else:
                    value_exp = self._translate_expression(child)
                self._add_instrs(self._handler_return_sinks(child, loc))
                break

        self._add_instr(Return(loc=loc, value=value_exp))

    _HTML_LITERAL = re.compile(r"<\s*[A-Za-z/!]")

    def _is_web_handler(self) -> bool:
        """A lambda registered as a route, or a method carrying an annotation some Java pack's
        entry point names (`@GetMapping`, JAX-RS `@GET`, Micronaut `@Get`)."""
        proc = self._current_proc
        if proc is None:
            return False
        if proc.name in self._handler_lambdas:
            return True
        cached = getattr(self, "_entry_patterns", None)
        if cached is None or cached[0] is not self.packs:
            cached = self._entry_patterns = (self.packs, entry_annotation_patterns(self.packs, "java"))
        patterns = cached[1]
        return any(annotation_marks_entry(patterns, a.name, a.canonical) for a in proc.annotations)

    def _handler_return_sinks(self, expr: TSNode, loc: Location) -> List[Instr]:
        """Sinks that are the VALUE a web handler returns (no call to hang a spec on):
        `return "redirect:" + url;` (Spring redirect view), `return "<p>" + name + "</p>";` (the
        body is the HTML response), and a tainted view name returned from a @Controller
        (Thymeleaf / FreeMarker view-name expression injection)."""
        if not self._is_web_handler():
            return []
        out: List[Instr] = []
        literal_html = any(
            self._HTML_LITERAL.search(self._get_text(n)) for n in self._descendants(expr, stop=())
            if n.type == "string_literal")
        if expr.type == "binary_expression" and literal_html:
            out.append(TaintSink(loc=loc, exp=self._hoisted_expression(expr), kind=SinkKind.HTML_OUTPUT,
                                 description="Handler returns a string with raw HTML around user data (XSS)"))
        for n in self._descendants(expr, stop=()):
            # `ResponseEntity.ok("<p>" + x + "</p>")` / `String.format("<p>%s</p>", x)`
            if n is expr:
                continue
            if n.type == "binary_expression" and n.parent is not None and n.parent.type == "argument_list" \
                    and any(self._HTML_LITERAL.search(self._get_text(m)) for m in self._descendants(n, stop=())
                            if m.type == "string_literal"):
                out.append(TaintSink(loc=loc, exp=self._hoisted_expression(n), kind=SinkKind.HTML_OUTPUT,
                                     description="Handler responds with raw HTML around user data (XSS)"))
        # the packs' [[handler_return]] entries: a prefix (`"redirect:" + url`) or a view name
        first = expr
        while first.type == "binary_expression" and first.child_by_field_name("left") is not None:
            first = first.child_by_field_name("left")
        entries = [h for p in self._file_packs() for h in p.handler_returns]
        prefixed = [h for h in entries if h.prefix and expr.type == "binary_expression"
                    and first.type == "string_literal" and self._get_text(first).strip('"').startswith(h.prefix)]
        for h in prefixed or [h for h in entries if not h.prefix and self._returns_view_name(expr, h)]:
            out.append(TaintSink(loc=loc, exp=self._hoisted_expression(expr), kind=resolve_sink_kind(h.kind),
                                 description=h.description or "Handler return value built from user data"))
        return out

    def _hoisted_expression(self, expr: TSNode) -> Exp:
        """`_translate_expression` with the calls inside lowered to temporaries first."""
        outer, self._in_call_args = self._in_call_args, True
        try:
            return self._translate_expression(expr)
        finally:
            self._in_call_args = outer

    def _returns_view_name(self, expr: TSNode, h) -> bool:
        """A value returned by a handler of a class `h.class_decorator` marks (Spring's view-resolving
        @Controller), of `h.return_type`, without `h.exclude_decorator` (@ResponseBody): a view name,
        which user data then selects (and with Thymeleaf evaluates)."""
        proc = self._current_proc
        if proc is None or not any(_glob_any(h.class_decorator, a.name, a.canonical)
                                   for a in (self._current_class_annotations or ())):
            return False
        if h.return_type and proc.ret_type_name not in h.return_type:
            return False
        if any(_glob_any(h.exclude_decorator, a.name, a.canonical) for a in proc.annotations):
            return False
        if expr.type == "identifier":
            return True
        if expr.type == "binary_expression":
            return any(n.type == "identifier" for n in self._descendants(expr, stop=()))
        return False

    def _translate_if(self, node: TSNode) -> None:
        """Translate if statement with dead path elimination"""
        loc = self._get_location(node)
        proc = self._current_proc
        if not proc:
            return

        condition = node.child_by_field_name("condition")

        # Try to evaluate condition at compile time for dead path elimination
        cond_value = self._try_evaluate_constant(condition) if condition else None

        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")

        # If condition is always true, only translate true branch
        if cond_value is True:
            if consequence:
                self._translate_statement(consequence)
            return

        # If condition is always false, only translate else branch
        if cond_value is False:
            if alternative:
                self._translate_statement(alternative)
            return

        # Condition is unknown - translate both branches normally
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)
        before_node = self._current_node

        true_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(true_node)

        false_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(false_node)

        join_node = proc.new_node(NodeKind.JOIN)
        proc.add_node(join_node)

        if before_node:
            before_node.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True))
            proc.connect(before_node.id, true_node.id)
            before_node.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False))
            proc.connect(before_node.id, false_node.id)

        if consequence:
            self._current_node = true_node
            self._translate_statement(consequence)
            if self._current_node:
                proc.connect(self._current_node.id, join_node.id)

        if alternative:
            self._current_node = false_node
            self._translate_statement(alternative)
            if self._current_node:
                proc.connect(self._current_node.id, join_node.id)
        else:
            proc.connect(false_node.id, join_node.id)

        self._current_node = join_node

    def _translate_while(self, node: TSNode) -> None:
        """Translate while loop"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)
        condition = node.child_by_field_name("condition")

        before_node = self._current_node

        loop_head = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(loop_head)

        # `break` has no SIL representation, so record here, the only place the
        # loop's parse tree is still available, whether any statement in the body
        # can transfer control out of the loop. The translator pairs this with the
        # loop condition to decide whether the loop can terminate at all.
        loop_head.loop_body_can_exit = body_can_exit_loop(node.child_by_field_name("body"))

        body_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(body_node)

        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)

        if before_node:
            proc.connect(before_node.id, loop_head.id)

        # The condition is evaluated in the loop head, on every iteration: an assignment in it
        # (`while ((line = br.readLine()) != null)`) runs there.
        self._current_node = loop_head
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)
        test = self._current_node or loop_head

        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True, kind=PruneKind.LOOP_ENTER))
        proc.connect(test.id, body_node.id)

        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False, kind=PruneKind.LOOP_EXIT))
        proc.connect(test.id, after_node.id)

        body = node.child_by_field_name("body")
        self._current_node = body_node
        if body:
            self._push_jump("loop", after_node, loop_head)
            try:
                self._translate_statement(body)
            finally:
                self._jumps.pop()

        if self._current_node:
            proc.connect(self._current_node.id, loop_head.id)

        self._current_node = after_node

    def _translate_for(self, node: TSNode) -> None:
        """Translate for loop"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        # Initialize: a declaration, or expressions (`for (i = 0, j = n; ...)`)
        for init in node.children_by_field_name("init"):
            if init.type == "local_variable_declaration":
                self._translate_local_var_declaration(init)
            else:
                self._translate_effect(init)

        before_node = self._current_node

        loop_head = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(loop_head)

        body_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(body_node)

        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)

        if before_node:
            proc.connect(before_node.id, loop_head.id)

        # evaluated in the loop head, on every iteration (an assignment in it runs there)
        self._current_node = loop_head
        condition = node.child_by_field_name("condition")
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)
        test = self._current_node or loop_head

        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True, kind=PruneKind.FOR_ENTER))
        proc.connect(test.id, body_node.id)

        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False, kind=PruneKind.FOR_EXIT))
        proc.connect(test.id, after_node.id)

        # `continue` runs the update, then the condition
        update_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(update_node)
        body = node.child_by_field_name("body")
        self._current_node = body_node
        if body:
            self._push_jump("loop", after_node, update_node)
            try:
                self._translate_statement(body)
            finally:
                self._jumps.pop()
        if self._current_node:
            proc.connect(self._current_node.id, update_node.id)
        self._current_node = update_node

        # Update: every expression of it (`i++, j--`)
        for update in node.children_by_field_name("update"):
            if self._current_node:
                self._translate_effect(update)

        if self._current_node:
            proc.connect(self._current_node.id, loop_head.id)

        self._current_node = after_node

    def _translate_do(self, node: TSNode) -> None:
        """`do { body } while (cond);`: the body runs first, then the condition (evaluated after
        every pass, assignments in it included) chooses between another pass and the exit."""
        proc = self._current_proc
        if not proc:
            return
        loc = self._get_location(node)
        before_node = self._current_node
        body_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(body_node)
        cond_node = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(cond_node)
        cond_node.loop_body_can_exit = body_can_exit_loop(node.child_by_field_name("body"))
        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)
        if before_node:
            proc.connect(before_node.id, body_node.id)
        self._current_node = body_node
        body = node.child_by_field_name("body")
        if body is not None:
            self._push_jump("loop", after_node, cond_node)
            try:
                self._translate_statement(body)
            finally:
                self._jumps.pop()
        if self._current_node:
            proc.connect(self._current_node.id, cond_node.id)
        self._current_node = cond_node
        condition = node.child_by_field_name("condition")
        condition_exp = self._translate_expression(condition) if condition else ExpConst.boolean(True)
        test = self._current_node or cond_node
        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=True, kind=PruneKind.LOOP_ENTER))
        proc.connect(test.id, body_node.id)
        test.add_instr(Prune(loc=loc, condition=condition_exp, is_true_branch=False, kind=PruneKind.LOOP_EXIT))
        proc.connect(test.id, after_node.id)
        self._current_node = after_node

    def _translate_enhanced_for(self, node: TSNode) -> None:
        """Translate enhanced for loop (for-each)"""
        proc = self._current_proc
        if not proc:
            return

        loc = self._get_location(node)

        name = node.child_by_field_name("name")
        value = node.child_by_field_name("value")
        loop_var = self._get_text(name) if name else "_iter"
        if value is not None and value.type == "method_invocation":
            # `for (String r : dao.findByCustomer(c))`: the iterated call is evaluated once,
            # before the loop, as a call of its own (its sinks, sources and callee apply).
            tmp = f"$iter{self._ident_counter}"
            self._ident_counter += 1
            self._add_instrs(self._translate_call_assignment(tmp, value, loc))
            iterable_exp = ExpVar(PVar(tmp))
        else:
            iterable_exp = self._translate_expression(value) if value else ExpConst.null()

        before_node = self._current_node

        loop_head = proc.new_node(NodeKind.LOOP_HEAD)
        proc.add_node(loop_head)

        body_node = proc.new_node(NodeKind.NORMAL)
        body_node.add_instr(Assign(loc=loc, id=PVar(loop_var), exp=ExpCall(ExpConst.string("next"), [iterable_exp])))
        proc.add_node(body_node)

        after_node = proc.new_node(NodeKind.NORMAL)
        proc.add_node(after_node)

        if before_node:
            proc.connect(before_node.id, loop_head.id)

        cond = ExpConst.boolean(True)
        loop_head.add_instr(Prune(loc=loc, condition=cond, is_true_branch=True, kind=PruneKind.FOR_ENTER))
        proc.connect(loop_head.id, body_node.id)

        loop_head.add_instr(Prune(loc=loc, condition=cond, is_true_branch=False, kind=PruneKind.FOR_EXIT))
        proc.connect(loop_head.id, after_node.id)

        body = node.child_by_field_name("body")
        self._current_node = body_node
        if body:
            self._push_jump("loop", after_node, loop_head)
            try:
                self._translate_statement(body)
            finally:
                self._jumps.pop()

        if self._current_node:
            proc.connect(self._current_node.id, loop_head.id)

        self._current_node = after_node

    def _translate_try(self, node: TSNode) -> None:
        """Translate try/catch/finally"""
        # The handler's control flow is not modelled below, so record that this
        # procedure's CFG understates how control can leave it.
        if self._current_proc:
            self._current_proc.has_exception_handler = True

        before = self._current_node            # a handler can be entered before the body ends
        if before is not None and self._current_proc is not None:
            start = self._current_proc.new_node(NodeKind.NORMAL)    # the body in nodes of its own
            self._current_proc.add_node(start)
            self._current_proc.connect(before.id, start.id)
            self._current_node = start
        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)
        self._translate_handlers(node, before)

    def _translate_handlers(self, node: TSNode, before=None) -> None:
        """Lower the catch clauses of a try as branches, then the finally.

        A catch runs only when the body throws, so it is an alternative to the
        normal exit, not a continuation of it: lowering it in sequence made
        every path run every handler (and a handler that rethrows ended every
        path). Exceptions are approximated as leaving the body at its end:
        after the body, control either skips the handlers or enters one of
        them, and all of these paths join before the finally block. A handler is also entered
        from before the body (`before`): a body that always returns or throws has no end, and
        its handlers would otherwise never run."""
        proc = self._current_proc
        catches = [c.child_by_field_name("body") for c in node.children
                   if c.type == "catch_clause"]
        catches = [c for c in catches if c is not None]
        after_body = self._current_node
        entries = [n for n in (after_body, before) if n is not None]
        entries = [n for i, n in enumerate(entries) if all(n is not m for m in entries[:i])]
        if proc and catches and entries:
            join_node = proc.new_node(NodeKind.JOIN)
            proc.add_node(join_node)
            reached = after_body is not None
            if after_body is not None:
                proc.connect(after_body.id, join_node.id)
            for catch_body in catches:
                handler = proc.new_node(NodeKind.NORMAL)
                proc.add_node(handler)
                for entry in entries:
                    proc.connect(entry.id, handler.id)
                self._current_node = handler
                self._translate_block(catch_body)
                if self._current_node is not None:
                    proc.connect(self._current_node.id, join_node.id)
                    reached = True
            self._current_node = join_node if reached else None
        for child in node.children:
            if child.type == "finally_clause":
                for fc in child.children:
                    if fc.type == "block":
                        self._translate_block(fc)

    def _translate_try_with_resources(self, node: TSNode) -> None:
        """Translate try-with-resources ``try (var x = ...) { ... }``.

        Without this, the entire body (and its sinks) is dropped -- a major
        recall gap on JDBC code, which conventionally opens the connection as a
        resource (``try (var connection = dataSource.getConnection())``).
        """
        # The handler's control flow is not modelled below, so record that this
        # procedure's CFG understates how control can leave it.
        if self._current_proc:
            self._current_proc.has_exception_handler = True

        resources = node.child_by_field_name("resources")
        if resources is not None:
            for r in resources.children:
                if r.type == "resource":
                    self._translate_resource(r)

        before = self._current_node            # a handler can be entered before the body ends
        if before is not None and self._current_proc is not None:
            start = self._current_proc.new_node(NodeKind.NORMAL)    # the body in nodes of its own
            self._current_proc.add_node(start)
            self._current_proc.connect(before.id, start.id)
            self._current_node = start
        body = node.child_by_field_name("body")
        if body:
            self._translate_block(body)
        self._translate_handlers(node, before)

    def _translate_resource(self, node: TSNode) -> None:
        """Translate a single try-with-resources resource (``var x = expr``) as
        an assignment so taint flows through resources (e.g. request streams)."""
        name_node = node.child_by_field_name("name")
        value_node = node.child_by_field_name("value")
        if name_node is None or value_node is None:
            return
        var_name = self._get_text(name_node)
        loc = self._get_location(node)
        if value_node.type == "method_invocation":
            self._add_instrs(self._translate_call_assignment(var_name, value_node, loc))
        elif value_node.type == "object_creation_expression":
            self._add_instrs(self._translate_object_creation_assignment(var_name, value_node, loc))
        else:
            self._add_instr(Assign(loc=loc, id=PVar(var_name),
                                   exp=self._translate_expression(value_node)))

    def _translate_switch(self, node: TSNode, result: Optional[str] = None) -> None:
        """A switch statement or expression. Each arm (`case X:` group or `case X ->` rule) is a
        branch from the condition; a group without a `break` falls through into the next, a rule
        never does. With a condition whose value the method knows (a constant), only the arm it
        selects runs (or `default`). A switch expression's value is written to `result` by each
        rule's expression and by `yield`."""
        proc = self._current_proc
        condition = node.child_by_field_name("condition")
        body = node.child_by_field_name("body")
        if proc is None or body is None:
            return
        cond_exp = self._hoisted_expression(condition) if condition is not None else ExpConst.null()
        known_value = None
        if condition:
            # Check if condition is wrapped in parentheses
            cond_text = self._get_text(condition).strip()
            if cond_text.startswith("(") and cond_text.endswith(")"):
                cond_text = cond_text[1:-1].strip()
            # Check if the condition variable has a known constant value
            if cond_text in self._constant_values:
                known_value = self._constant_values[cond_text]

        arms = [c for c in body.named_children if c.type in ("switch_block_statement_group", "switch_rule")]
        labels = [self._arm_labels(a) for a in arms]
        if known_value is not None and all(values is not None for _, values, _ in labels):
            # The arm the constant selects (else default), falling through as Java does.
            start = next((i for i, (_, values, _) in enumerate(labels) if str(known_value) in values), None)
            if start is None:
                start = next((i for i, (default, _, _) in enumerate(labels) if default), None)
            after = proc.new_node(NodeKind.NORMAL)          # where a nested `break` leaves to
            proc.add_node(after)
            self._push_jump("switch", after)
            try:
                for arm in arms[start:] if start is not None else []:
                    if self._translate_switch_arm(arm, result) or arm.type == "switch_rule":
                        break
            finally:
                self._jumps.pop()
            if self._current_node is not None:
                proc.connect(self._current_node.id, after.id)
            self._current_node = after
            return

        before = self._current_node
        loc = self._get_location(node)
        join = proc.new_node(NodeKind.JOIN)
        proc.add_node(join)
        entries = []
        for arm, (_, _, patterns) in zip(arms, labels):
            entry = proc.new_node(NodeKind.NORMAL)
            proc.add_node(entry)
            if before is not None:
                proc.connect(before.id, entry.id)
            for name in patterns:                      # `case String s ->`: s is the value
                entry.add_instr(Assign(loc=loc, id=PVar(name), exp=cond_exp))
            entries.append(entry)
        if before is not None and not any(default for default, _, _ in labels):
            proc.connect(before.id, join.id)           # no arm matches
        self._push_jump("switch", join)
        try:
            for i, arm in enumerate(arms):
                self._current_node = entries[i]
                ends = self._translate_switch_arm(arm, result)
                if self._current_node is None:
                    continue
                if ends or arm.type == "switch_rule" or i == len(arms) - 1:
                    proc.connect(self._current_node.id, join.id)
                else:
                    proc.connect(self._current_node.id, entries[i + 1].id)   # falls through
        finally:
            self._jumps.pop()
        self._current_node = join

    def _arm_labels(self, arm: TSNode):
        """(has a `default` label, the constant label values as text (None when a label is a
        pattern or not a literal), the names its patterns bind)."""
        default, values, patterns = False, [], []
        literal = True
        for label in (c for c in arm.named_children if c.type == "switch_label"):
            if self._get_text(label).strip() == "default":
                default = True
                continue
            for v in label.named_children:
                if v.type == "identifier" and self._get_text(v) == "default":
                    default = True
                elif v.type == "pattern":
                    literal = False
                    patterns += self._pattern_bindings(v)
                elif v.type == "guard":
                    continue
                elif v.type in ("character_literal", "string_literal"):
                    values.append(self._get_text(v)[1:-1])
                elif v.type.endswith("_literal"):
                    n = self._int_literal(v) if "integer" in v.type else None
                    values.append(str(n) if n is not None else self._get_text(v))
                else:
                    literal = False                    # an enum constant or a named constant
        return default, (values if literal else None), patterns

    def _translate_switch_arm(self, arm: TSNode, result: Optional[str]) -> bool:
        """Translate one arm; True when it ends the switch (`break`, `yield`, a rule)."""
        if arm.type == "switch_rule":
            body = next((c for c in arm.named_children if c.type != "switch_label"), None)
            if body is None:
                return True
            if result is not None and body.type == "expression_statement":
                expr = next((c for c in body.named_children
                             if c.type not in ("line_comment", "block_comment")), None)
                if expr is not None:                   # `case 1 -> value;`
                    self._add_instr(Assign(loc=self._get_location(body), id=PVar(result),
                                           exp=self._assigned_value(expr, self._get_location(body))))
                return True
            self._switch_results.append(result)
            try:
                self._translate_statement(body)
            finally:
                self._switch_results.pop()
            return True
        self._switch_results.append(result)
        try:
            for stmt in arm.named_children:
                if stmt.type == "switch_label":
                    continue
                if stmt.type == "break_statement":
                    return True
                self._translate_statement(stmt)
                if stmt.type == "yield_statement":
                    return True
        finally:
            self._switch_results.pop()
        return False

    def _translate_yield(self, node: TSNode) -> None:
        """`yield v;` gives the enclosing switch expression its value."""
        result = self._switch_results[-1] if self._switch_results else None
        expr = next((c for c in node.named_children if c.type not in ("line_comment", "block_comment")), None)
        if result is not None and expr is not None:
            loc = self._get_location(node)
            self._add_instr(Assign(loc=loc, id=PVar(result), exp=self._assigned_value(expr, loc)))

    def _translate_throw(self, node: TSNode) -> None:
        """Translate throw: the path leaves the method without a return value
        (the exception object is not what the method returns)."""
        self._add_instr(Return(loc=self._get_location(node), value=None))

    def _argv_views(self, spec: Optional[ProcSpec], args: List[TSNode], args_exp: list) -> list:
        """A command sink whose argument may be the argument vector itself (`argv_from`:
        `Runtime.exec(String[])`): its first element is the program, and the other elements are
        handed to the program as they are, without a shell, unless the program is a shell given
        a command flag (`{"/bin/sh", "-c", cmd}`), whose next element is a command line
        (specs/data/shells.toml). At that position the call reads the program and such command
        lines, not every element (the C frontend reads `execl`'s arguments the same way)."""
        pos = spec.argv_from if spec is not None and spec.is_taint_sink() else None
        if pos is None or pos >= len(args) or pos >= len(args_exp):
            return args_exp
        elements = self._argv_elements(args[pos])
        if elements is None:
            return args_exp
        out = list(args_exp)
        out[pos] = (self._argv_command(elements), out[pos][1])
        return out

    def _argv_elements(self, node: TSNode) -> Optional[List[TSNode]]:
        """The elements of an argument vector written out: `new String[]{...}`, or a local
        initialised with one that is never written and read nowhere else."""
        init = node
        if node.type == "identifier":
            name = self._get_text(node)
            init = self._find_initializer(node, name)
            scope = init.parent if init is not None else None
            while scope is not None and scope.type not in ("method_declaration", "constructor_declaration",
                                                           "lambda_expression", "class_body"):
                scope = scope.parent
            if scope is None or scope.type == "class_body":
                return None
            uses = [n for n in self._descendants(scope, stop=("class_body",))
                    if n.type == "identifier" and self._get_text(n) == name]
            if len(uses) != 2:                        # the declaration and this argument
                return None
        if init is not None and init.type == "array_creation_expression":
            init = init.child_by_field_name("value")
        if init is None or init.type != "array_initializer":
            return None
        return [c for c in init.named_children if c.type not in ("line_comment", "block_comment")]

    def _argv_command(self, elements: List[TSNode]) -> Exp:
        """What an argument vector runs: the program, plus the element after a shell's command flag."""
        if not elements:
            return ExpConst.null()
        literal = [self._string_literal_value(e) if e.type == "string_literal" else None for e in elements]
        parts = [elements[0]]
        if literal[0] is not None and is_shell(literal[0]):
            flags = shells().command_flags                 # specs/data/shells.toml
            parts += [elements[i + 1] for i in range(1, len(elements) - 1)
                      if literal[i] is not None and literal[i].lower() in flags]
        exps = [self._hoisted_expression(p) for p in parts]
        return exps[0] if len(exps) == 1 else ExpStringConcat(exps)

    def _starts_with_test(self, node: TSNode, args: List[Exp]) -> Optional[Exp]:
        """`next.startsWith("/")` written as a method on the variable (`next.startsWith(...)`),
        the shape the translator's same-origin redirect guard reads from the condition text."""
        name, obj = node.child_by_field_name("name"), node.child_by_field_name("object")
        if (name is None or obj is None or obj.type != "identifier" or self._get_text(name) != "startsWith"
                or len(args) != 1 or not isinstance(args[0], ExpConst) or not isinstance(args[0].value, str)):
            return None
        return ExpCall(ExpFieldAccess(ExpVar(PVar(self._get_text(obj))), "startsWith"), args)

    def _url_host_access(self, node: TSNode) -> Optional[Exp]:
        """`new URL(u).getHost()` / `new URI(u).getHost()` as the field read `new URL(u).host`: the
        shape the translator's allow-list guard (`HOSTS.contains(new URL(u).getHost())`) reads."""
        name = node.child_by_field_name("name")
        obj = node.child_by_field_name("object")
        guards = _guards()
        if (name is None or obj is None or self._get_text(name) not in guards.host_getters
                or obj.type != "object_creation_expression"
                or f"new {self._get_text(obj.child_by_field_name('type'))}" not in guards.url_parsers):
            return None
        if node.child_by_field_name("arguments") is not None and node.child_by_field_name("arguments").named_child_count:
            return None
        return ExpFieldAccess(self._translate_expression(obj), "host")

    def _translate_expression(self, node: TSNode) -> Exp:
        """Translate expression"""
        if node is None:
            return ExpConst.null()

        if node.type == "identifier":
            return ExpVar(PVar(self._get_text(node)))

        elif node.type in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal",
                           "binary_integer_literal"):
            return ExpConst.integer(self._int_literal(node) or 0)

        elif node.type in ("decimal_floating_point_literal", "hex_floating_point_literal"):
            try:
                return ExpConst.integer(int(float(self._get_text(node))))
            except ValueError:
                return ExpConst.integer(0)

        elif node.type == "string_literal":
            text = self._get_text(node)
            return ExpConst.string(text[1:-1] if len(text) >= 2 else text)

        elif node.type == "character_literal":
            text = self._get_text(node)
            return ExpConst.string(text[1:-1] if len(text) >= 2 else text)

        elif node.type == "true":
            return ExpConst.boolean(True)

        elif node.type == "false":
            return ExpConst.boolean(False)

        elif node.type == "null_literal":
            return ExpConst.null()

        elif node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op_node = node.child_by_field_name("operator")
            left_exp = self._translate_expression(left)
            right_exp = self._translate_expression(right)
            op = self._get_text(op_node) if op_node else "+"
            if op == "+":
                return ExpStringConcat([left_exp, right_exp])
            return ExpBinOp(op, left_exp, right_exp)

        elif node.type == "unary_expression":
            op_node = node.child_by_field_name("operator")
            operand = node.child_by_field_name("operand")
            op = self._get_text(op_node) if op_node else "-"
            return ExpUnOp(op, self._translate_expression(operand))

        elif node.type == "field_access":
            obj = node.child_by_field_name("object")
            field = node.child_by_field_name("field")
            fname = self._get_text(field) if field else ""
            if obj is not None and obj.type == "this" and self._this_field_is_bare(fname):
                # `this.username` reads the field `username` (when no parameter shadows it):
                # one name for one value, so a field an entry point taints is seen either way.
                return ExpVar(PVar(fname))
            return ExpFieldAccess(self._translate_expression(obj), fname)

        elif node.type == "array_access":
            arr = node.child_by_field_name("array")
            idx = node.child_by_field_name("index")
            # a call written in the index (`SECRETS[new Random().nextInt(n)]`) runs before the
            # read: lowered like a call argument, so its spec (a weak-random source) applies
            outer, self._in_call_args = self._in_call_args, True
            try:
                index = self._translate_expression(idx)
            finally:
                self._in_call_args = outer
            return ExpIndex(self._translate_expression(arr), index)

        elif node.type == "method_invocation":
            hoisted = self._hoist_nested_call(node)
            if hoisted is not None:
                return hoisted
            host = self._url_host_access(node)
            if host is not None:
                return host
            method_name = self._get_method_name(node)
            args = [self._translate_expression(a) for a in self._get_method_args(node)]
            starts = self._starts_with_test(node, args)
            if starts is not None:
                return starts
            return ExpCall(ExpConst.string(method_name), args)

        elif node.type == "object_creation_expression":
            type_node = node.child_by_field_name("type")
            type_name = self._get_text(type_node) if type_node else "Object"
            args = []
            args_node = node.child_by_field_name("arguments")
            if args_node:
                for child in args_node.children:
                    if child.type not in ("(", ")", ",", "line_comment", "block_comment"):
                        args.append(self._translate_expression(child))
            return ExpCall(ExpConst.string(f"new {type_name}"), args)

        elif node.type == "parenthesized_expression":
            for child in node.named_children:
                if child.type not in ("line_comment", "block_comment"):
                    return self._translate_expression(child)
            return ExpConst.null()

        elif node.type == "ternary_expression":
            # Handle ternary: condition ? consequence : alternative
            cond = node.child_by_field_name("condition")
            conseq = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")

            # Try to evaluate condition statically for dead path elimination
            cond_value = self._try_evaluate_constant(cond) if cond else None

            if cond_value is True:
                # Condition is always true - return consequence (taint doesn't flow through alt)
                return self._translate_expression(conseq) if conseq else ExpConst.null()
            elif cond_value is False:
                # Condition is always false - return alternative (taint doesn't flow through conseq)
                return self._translate_expression(alt) if alt else ExpConst.null()
            # Either branch's value, never the condition's: the translator folds the condition
            # over the constants the path knows, else takes the taint of either branch. Bound to a
            # temporary first, where the translator reads a conditional value wherever it is
            # written (a sink argument, a concatenation, a return).
            return self._hoist_value(node, "$tern", lambda: ExpTernary(
                self._condition_expression(cond), self._translate_expression(conseq),
                self._translate_expression(alt)))

        elif node.type == "cast_expression":
            value = node.child_by_field_name("value")
            return self._translate_expression(value)

        elif node.type == "this":
            return ExpVar(PVar("this"))

        elif node.type == "array_creation_expression":
            # `new String[]{a, b}` holds its elements; `new byte[n]` holds no data yet (its size
            # is an allocation sink of its own, see _allocation_size_sinks)
            init = node.child_by_field_name("value")
            return self._translate_expression(init) if init is not None else ExpConst.null()

        elif node.type == "array_initializer":
            # `{a, "b"}`: the array carries every element's data (it used to be a variable named
            # by its text, which only a brace-splitting rule in the translator read, and no
            # element that was itself an expression)
            elements = self._array_elements(node)
            return ExpStringConcat(elements) if elements else ExpConst.null()

        elif node.type == "assignment_expression":
            # `a = b = x`, `(line = br.readLine()) != null`: the assignment happens where the
            # expression is evaluated, and the expression's value is the target's new value
            key = (node.start_byte, node.end_byte)
            if key not in self._evaluated and self._current_node is not None:
                self._evaluated.add(key)
                self._translate_assignment(node)
            return self._translate_expression(node.child_by_field_name("left"))

        elif node.type == "update_expression":
            # `a[i++]`: the variable's value (the increment is emitted where it is evaluated)
            key = (node.start_byte, node.end_byte)
            if key not in self._evaluated and self._current_node is not None:
                self._evaluated.add(key)
                self._translate_update(node)
            operand = next((c for c in node.named_children), None)
            return self._translate_expression(operand) if operand is not None else ExpConst.null()

        elif node.type == "switch_expression":
            # `x = switch (k) { case 1 -> a; default -> b; }`: the arms are branches that each write
            # the switch's value into a temporary (evaluated once, where the expression is)
            key = (node.start_byte, node.end_byte)
            tmp = self._hoisted_values.get(key)
            if tmp is None and self._current_node is not None and self._current_proc is not None:
                tmp = f"$sw{self._ident_counter}"
                self._ident_counter += 1
                self._hoisted_values[key] = tmp
                self._add_instr(Assign(loc=self._get_location(node), id=PVar(tmp), exp=ExpConst.null()))
                self._translate_switch(node, result=tmp)
            if tmp is not None:
                return ExpVar(PVar(tmp))

        elif node.type == "instanceof_expression":
            # `o instanceof String s`: the pattern binds s to o's value; bound where the test is
            # evaluated (s is only in scope where the test held, so this is the value it has
            # there). A record pattern binds each of its components to a part of o.
            left = node.child_by_field_name("left")
            left_exp = self._translate_expression(left)
            key = (node.start_byte, node.end_byte)
            if key not in self._evaluated and self._current_node is not None:
                self._evaluated.add(key)
                loc = self._get_location(node)
                for name in self._pattern_bindings(node):
                    self._add_instr(Assign(loc=loc, id=PVar(name), exp=left_exp))
            right = node.child_by_field_name("right") or node.child_by_field_name("pattern")
            return ExpBinOp("instanceof", left_exp, ExpConst.string(self._get_text(right).split("(")[0].strip()))

        # Default: the node's source text as a variable name. The data such a node carries is
        # lost, so each node type that reaches here is recorded (`Program.unlowered_syntax`,
        # held to an allowlist by tests/test_lowering_coverage_java.py).
        self._unlowered[node.type] = self._unlowered.get(node.type, 0) + 1
        return ExpVar(PVar(self._get_text(node))) if self._get_text(node) else ExpConst.null()

    def _condition_expression(self, node: Optional[TSNode]) -> Exp:
        """A condition as an `if` lowers it: calls stay in the expression (`ALLOWED.contains(x)`),
        where the translator reads what a guard proves, even inside a call's arguments."""
        outer, self._in_call_args = self._in_call_args, False
        try:
            return self._translate_expression(node)
        finally:
            self._in_call_args = outer

    def _int_literal(self, node: TSNode) -> Optional[int]:
        """The value of a Java integer literal (`0x1F`, `0b101`, `017` octal, `1_000L`)."""
        text = self._get_text(node).replace("_", "").rstrip("lL")
        try:
            if node.type == "octal_integer_literal" or (len(text) > 1 and text[0] == "0" and text.isdigit()):
                return int(text, 8)
            return int(text, 0)
        except ValueError:
            return None

    def _array_elements(self, init: TSNode) -> List[Exp]:
        """The elements of an array initializer, calls inside them lowered as calls."""
        return [self._hoisted_expression(c) for c in init.named_children
                if c.type not in ("line_comment", "block_comment")]

    def _pattern_bindings(self, node: TSNode) -> List[str]:
        """The names an instanceof pattern binds (`String s`, `Point(int x, var y)`, nested
        record patterns), from the syntax tree."""
        name = node.child_by_field_name("name")
        if name is not None:
            return [self._get_text(name)]
        out: List[str] = []
        for n in self._descendants(node, stop=("argument_list", "lambda_expression", "class_body")):
            if n.type in ("type_pattern", "record_pattern_component") and n.named_children:
                last = n.named_children[-1]
                if last.type == "identifier":
                    out.append(self._get_text(last))
        return out

    def _hoist_value(self, node: TSNode, prefix: str, build) -> Exp:
        """`build()` bound to a temporary assigned right before the statement that uses the
        value (once per node), so the translator reads it as an assignment's value; inline when
        there is no statement to precede (no current node)."""
        key = (node.start_byte, node.end_byte)
        tmp = self._hoisted_values.get(key)
        if tmp is not None:
            return ExpVar(PVar(tmp))
        exp = build()
        if self._current_node is None or self._current_proc is None:
            return exp
        tmp = f"{prefix}{self._ident_counter}"
        self._ident_counter += 1
        self._hoisted_values[key] = tmp
        self._add_instr(Assign(loc=self._get_location(node), id=PVar(tmp), exp=exp))
        return ExpVar(PVar(tmp))

    # =========================================================================
    # Helpers
    # =========================================================================

    def _get_text(self, node: TSNode) -> str:
        if node is None:
            return ""
        # tree-sitter reports BYTE offsets. Slicing the source *string* by those
        # offsets corrupts every identifier after any multi-byte character (a
        # `©` in a copyright header, an accented name, unicode in a string), so
        # slice the UTF-8 bytes and decode. Getting this wrong silently mangles
        # sink/source names and destroys detection on such files.
        return self._source_bytes[node.start_byte:node.end_byte].decode(
            "utf-8", errors="replace")

    def _get_location(self, node) -> Location:
        if hasattr(node, 'start_point'):
            return Location(
                file=self._filename,
                line=node.start_point[0] + 1,
                column=node.start_point[1],
                end_line=node.end_point[0] + 1,
                end_column=node.end_point[1]
            )
        return Location(file=self._filename, line=1, column=0)

    def _try_evaluate_constant(self, node: TSNode) -> Optional[Any]:
        """
        Try to evaluate a constant expression at compile time.

        Used for dead path elimination - if we can prove a condition is
        always true or false, we can avoid propagating taint through
        unreachable branches.

        Returns:
            True/False for boolean expressions
            int/float for numeric expressions
            None if cannot be evaluated
        """
        if node is None:
            return None

        # Integer literals
        if node.type == "decimal_integer_literal":
            try:
                return int(self._get_text(node))
            except ValueError:
                return None

        # Boolean literals
        if node.type in ("true", "false"):
            return node.type == "true"

        # Parenthesized expressions
        if node.type == "parenthesized_expression":
            for child in node.children:
                if child.type not in ("(", ")"):
                    return self._try_evaluate_constant(child)

        # Binary expressions (arithmetic and comparison)
        if node.type == "binary_expression":
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            op_node = node.child_by_field_name("operator")
            if not (left and right and op_node):
                return None

            left_val = self._try_evaluate_constant(left)
            right_val = self._try_evaluate_constant(right)

            if left_val is None or right_val is None:
                return None

            op = self._get_text(op_node)

            # Arithmetic operators
            if op == "+":
                return left_val + right_val
            elif op == "-":
                return left_val - right_val
            elif op == "*":
                return left_val * right_val
            elif op == "/" and right_val != 0:
                return left_val // right_val if isinstance(left_val, int) and isinstance(right_val, int) else left_val / right_val
            elif op == "%":
                return left_val % right_val

            # Comparison operators
            elif op == ">":
                return left_val > right_val
            elif op == "<":
                return left_val < right_val
            elif op == ">=":
                return left_val >= right_val
            elif op == "<=":
                return left_val <= right_val
            elif op == "==":
                return left_val == right_val
            elif op == "!=":
                return left_val != right_val

            # Logical operators
            elif op == "&&":
                return bool(left_val) and bool(right_val)
            elif op == "||":
                return bool(left_val) or bool(right_val)

        # Variable lookup (for constants like 'num = 106')
        if node.type == "identifier":
            var_name = self._get_text(node)
            if var_name in self._constant_values:
                return self._constant_values[var_name]

        # Unary expressions
        if node.type == "unary_expression":
            operand = node.child_by_field_name("operand")
            op = None
            for child in node.children:
                if child.type not in ("identifier", "decimal_integer_literal", "parenthesized_expression"):
                    op = self._get_text(child)
                    break
            if operand and op:
                val = self._try_evaluate_constant(operand)
                if val is not None:
                    if op == "-":
                        return -val
                    elif op == "!":
                        return not bool(val)

        return None

    @staticmethod
    def _call_object(node: Optional[TSNode]) -> Optional[TSNode]:
        """The receiver a call is made on, without the parentheses and casts written around it
        (`((HttpServletRequest) req).getHeader(h)` is a call on `req`)."""
        obj = node.child_by_field_name("object") if node is not None else None
        while obj is not None and obj.type in ("parenthesized_expression", "cast_expression"):
            obj = obj.child_by_field_name("value") if obj.type == "cast_expression" else \
                next((c for c in obj.named_children if c.type not in ("line_comment", "block_comment")), None)
        return obj

    def _receiver_cast_type(self, node: Optional[TSNode]) -> Optional[str]:
        """The type a call's receiver is cast to (the outermost cast), which is its static type at
        the call (`((HttpServletRequest) req).getHeader(h)`: HttpServletRequest)."""
        obj = node.child_by_field_name("object") if node is not None else None
        while obj is not None and obj.type == "parenthesized_expression":
            obj = next((c for c in obj.named_children if c.type not in ("line_comment", "block_comment")), None)
        if obj is not None and obj.type == "cast_expression":
            return self._type_name(obj.child_by_field_name("type"))
        return None

    _DOT_SPACE = re.compile(r"\s*\.\s*")

    def _dotted_text(self, node: Optional[TSNode]) -> str:
        """A receiver's text as a name: a chain written over several lines
        (`org.owasp\\n    .esapi.ESAPI.encoder()`) is the same name as on one line. Text holding a
        literal or a comment is left as written."""
        text = self._get_text(node)
        if any(q in text for q in ('"', "'", "//", "/*")):
            return text
        return self._DOT_SPACE.sub(".", text)

    def _get_method_name(self, node: TSNode) -> str:
        name = node.child_by_field_name("name")
        obj = self._call_object(node)
        if obj and name:
            return f"{self._dotted_text(obj)}.{self._get_text(name)}"
        elif name:
            return self._get_text(name)
        return ""

    def _get_method_args(self, node: TSNode) -> List[TSNode]:
        args = []
        args_node = node.child_by_field_name("arguments")
        if args_node:
            for child in args_node.children:
                if child.type not in ("(", ")", ",", "line_comment", "block_comment"):
                    args.append(child)
        return args

    def _new_ident(self, prefix: str = "tmp") -> Ident:
        ident = Ident(prefix, self._ident_counter)
        self._ident_counter += 1
        return ident

    def _add_instr(self, instr: Instr) -> None:
        if self._current_node:
            self._current_node.add_instr(instr)

    def _add_instrs(self, instrs: List[Instr]) -> None:
        for instr in instrs:
            self._add_instr(instr)
