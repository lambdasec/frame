"""Java project classes for typing calls on them (`tests/test_java_project_types.py`).

A file scanned alone does not know a class another file of the project declares, so a call on
a value of that class has no result type: `var connection = dataSource.getConnection()` with
`dataSource` a `LessonDataSource` (a project class implementing `javax.sql.DataSource`) left
`connection.prepareStatement(...)` untyped, and the SQL sink unmatched. A directory scan reads
every Java file's classes first (`collect`): each class's declared method return types, qualified
through its own file's imports, and its supertypes. The frontend then types such a call by the
project method's declared return type, or, for a method the class does not declare, by what its
supertypes declare or document (`JAVA_RETURN_TYPES`). A class name two files declare is left out,
and a type the file cannot qualify (a wildcard import, a type variable) is no type: never guessed.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Set

_PRIMITIVES = {"void", "boolean", "byte", "char", "short", "int", "long", "float", "double", "var"}
# java.lang types a file uses without importing them, that a project method may return
_JAVA_LANG = {"String", "Object", "Integer", "Long", "Boolean", "Double", "Float", "Short", "Byte",
              "Character", "StringBuilder", "StringBuffer", "Number", "Class", "Thread",
              "Runtime", "Process", "ProcessBuilder", "Iterable", "CharSequence"}


def _text(node, source: bytes) -> str:
    return source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _simple_type(node, source: bytes) -> Optional[str]:
    """`List<String>` -> `List`, `java.sql.Connection` -> `java.sql.Connection`; None for a
    primitive, an array or no type."""
    if node is None:
        return None
    if node.type == "generic_type":
        node = node.named_children[0] if node.named_children else None
        if node is None:
            return None
    if node.type in ("array_type", "integral_type", "floating_point_type", "boolean_type", "void_type"):
        return None
    if node.type not in ("type_identifier", "scoped_type_identifier"):
        return None
    t = _text(node, source)
    return None if t in _PRIMITIVES else t


def collect(files: Iterable[Any], parser) -> Dict[str, Dict[str, Any]]:
    """Simple class name -> {"returns": {method: type}, "supers": [simple names]} for the Java
    files' classes and interfaces. A return type is qualified (`java.sql.Connection`) when the
    declaring file imports it or it is in java.lang, and kept simple when it is a project class;
    any other type is left out. A method declared with two return types (overloads) is left out."""
    declared: Dict[str, List[Dict[str, Any]]] = {}
    parsed = []
    for path in files:
        try:
            source = open(path, "rb").read()
        except OSError:
            continue
        root = parser.parse(source).root_node
        parsed.append((root, source))
        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type in ("class_declaration", "interface_declaration"):
                name = n.child_by_field_name("name")
                if name is not None:
                    declared.setdefault(_text(name, source), [])
    project = set(declared)
    out: Dict[str, Dict[str, Any]] = {}
    clash: Set[str] = set()
    for root, source in parsed:
        imports: Dict[str, str] = {}
        for imp in root.named_children:
            if imp.type != "import_declaration" or "*" in _text(imp, source) or "static" in _text(imp, source):
                continue
            ident = next((c for c in imp.named_children if c.type == "scoped_identifier"), None)
            if ident is not None:
                q = _text(ident, source)
                imports[q.rsplit(".", 1)[-1]] = q

        def qualify(t: Optional[str], type_params: Set[str]) -> Optional[str]:
            if not t or t in type_params:
                return None
            if "." in t:
                return t
            if t in project:
                return t
            if t in imports:
                return imports[t]
            if t in _JAVA_LANG:
                return f"java.lang.{t}"
            return None

        stack = [root]
        while stack:
            n = stack.pop()
            stack.extend(n.named_children)
            if n.type not in ("class_declaration", "interface_declaration"):
                continue
            name_node = n.child_by_field_name("name")
            if name_node is None:
                continue
            cls = _text(name_node, source)
            if cls in out:
                clash.add(cls)
                continue
            tparams = {_text(c.child_by_field_name("name") or c, source)
                       for tp in [n.child_by_field_name("type_parameters")] if tp is not None
                       for c in tp.named_children if c.type == "type_parameter"}
            supers: List[str] = []
            sup = n.child_by_field_name("superclass")
            if sup is not None:
                t = _simple_type(next(iter(sup.named_children), None), source)
                if t:
                    supers.append(t.rsplit(".", 1)[-1])
            for field in ("interfaces", "extends_interfaces"):
                node = n.child_by_field_name(field) if field == "interfaces" else next(
                    (c for c in n.named_children if c.type == "extends_interfaces"), None)
                if node is None:
                    continue
                for lst in node.named_children:
                    for t_node in (lst.named_children if lst.type == "type_list" else [lst]):
                        t = _simple_type(t_node, source)
                        if t:
                            supers.append(t.rsplit(".", 1)[-1])
            returns: Dict[str, Optional[str]] = {}
            body = n.child_by_field_name("body")
            for m in (body.named_children if body is not None else ()):
                if m.type != "method_declaration":
                    continue
                mname = m.child_by_field_name("name")
                if mname is None:
                    continue
                mtparams = {_text(c.child_by_field_name("name") or c, source)
                            for tp in [m.child_by_field_name("type_parameters")] if tp is not None
                            for c in tp.named_children if c.type == "type_parameter"}
                q = qualify(_simple_type(m.child_by_field_name("type"), source), tparams | mtparams)
                key = _text(mname, source)
                if key in returns and returns[key] != q:
                    returns[key] = None                    # overloads disagree: no one type
                else:
                    returns.setdefault(key, q)
            out[cls] = {"returns": {k: v for k, v in returns.items() if v}, "supers": supers}
    return {k: v for k, v in out.items() if k not in clash}


def return_type(classes: Dict[str, Dict[str, Any]], owner: str, method: str,
                library_returns: Dict[str, str], _seen: Optional[Set[str]] = None) -> Optional[str]:
    """The type `owner.method(...)` returns for a project class `owner`: its declared return
    type, else the nearest supertype's (a project class's declaration, or a library type's
    documented return, `library_returns` keyed `Type.method`)."""
    seen = (_seen or set()) | {owner}
    info = classes.get(owner)
    if info is None:
        return None
    if method in info["returns"]:
        return info["returns"][method]
    for sup in info["supers"]:
        if sup in seen:
            continue
        lib = library_returns.get(f"{sup}.{method}")
        if lib:
            return lib
        found = return_type(classes, sup, method, library_returns, seen)
        if found:
            return found
    return None
