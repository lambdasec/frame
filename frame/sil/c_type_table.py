"""Project-wide C/C++ type facts the memory-safety range checks resolve through.

The C integer model (`c_int_model.INT_TYPES`) knows the width of the standard integer types
written out (`unsigned int`, `uint32_t`, ...), but real code declares a variable with a library
typedef (`png_uint_32`, `uLong`) whose width lives in a header, often another file. Without
resolving that typedef the overflow / truncation / out-of-bounds checks create no candidate at
all, which is the measured reason Frame's C memory-safety ceiling on real code is near zero.

This module reads, from a translation unit's tree-sitter tree (never guessed, never from text
patterns over the whole file):

- `typedefs`: each `typedef <base> <name>;` as `name -> base text` (one hop; chains resolved
  by `resolve_int_typedefs`). Only plain scalar typedefs are kept; pointer, array and function
  typedefs are not integers and are skipped.
- `int_macros`: each `#define NAME <integer literal>` as `name -> value`.
- `struct_fields`: each named `struct`/`union` as `name -> {field: type text}`, for the field
  definedness and region reasoning of later phases.

In a directory scan the scanner merges these across every C/C++ file (the `_project_c_types`
pre-pass), so a typedef in one header resolves a width in another file. A name two files define
differently is dropped, as the escaper pre-pass does.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Optional

from .c_int_model import INT_TYPES, SIGNED_PLATFORM_TYPES, UNSIGNED_PLATFORM_TYPES

_STDINT_RE = re.compile(r"^u?int(_fast|_least)?\d+_t$")
_MODELLED_WIDE = set(SIGNED_PLATFORM_TYPES) | set(UNSIGNED_PLATFORM_TYPES)
_INT_LITERAL_RE = re.compile(r"^[+-]?(0[xX][0-9a-fA-F]+|0[bB][01]+|\d+)[uUlL]*$")


@dataclass
class CTypeInfo:
    """Raw, one-hop type facts of one or more translation units."""
    typedefs: Dict[str, str] = field(default_factory=dict)
    int_macros: Dict[str, int] = field(default_factory=dict)
    struct_fields: Dict[str, Dict[str, str]] = field(default_factory=dict)
    # a typedef name -> the struct/union key its fields live under (`png_row_infop` ->
    # `png_row_info`), including pointer typedefs, so a variable's field type resolves
    struct_aliases: Dict[str, str] = field(default_factory=dict)


def _norm(text: str) -> str:
    """Normalise a type's spelling: drop qualifiers and the `struct`/`union`/`enum` keyword,
    collapse whitespace. `const unsigned int ` -> `unsigned int`."""
    text = re.sub(r"\b(const|volatile|register|struct|union|enum)\b", " ", text)
    return " ".join(text.replace("*", " * ").split())


def is_modelled_int(name: str) -> bool:
    """True when the integer model knows this type's width or at least its signedness."""
    return name in INT_TYPES or name in _MODELLED_WIDE or bool(_STDINT_RE.match(name))


def _int_literal(text: str) -> Optional[int]:
    text = text.strip()
    if not _INT_LITERAL_RE.match(text):
        return None
    body = re.sub(r"[uUlL]+$", "", text)
    try:
        return int(body, 0)
    except ValueError:
        return None


def collect(tree, source: bytes) -> CTypeInfo:
    """Read the type facts of one parsed translation unit from its syntax tree."""
    info = CTypeInfo()
    root = tree.root_node

    def text(node) -> str:
        return source[node.start_byte:node.end_byte].decode("utf-8", "replace")

    stack = [root]
    while stack:
        node = stack.pop()
        for child in node.children:
            stack.append(child)
        if node.type == "type_definition":
            _read_typedef(node, text, info)
        elif node.type in ("struct_specifier", "union_specifier"):
            _read_struct(node, text, info)
        elif node.type == "preproc_def":
            _read_macro(node, text, info)
    return info


def _read_typedef(node, text, info: CTypeInfo) -> None:
    type_node = node.child_by_field_name("type")
    decl = node.child_by_field_name("declarator")
    if type_node is None or decl is None:
        return

    # A struct/union alias: the new name (from a plain or a pointer declarator) points at the
    # key the struct's fields live under, so `png_row_infop p; p->f` resolves `f`'s type.
    struct_key = None
    if type_node.type in ("struct_specifier", "union_specifier"):
        name = type_node.child_by_field_name("name")
        struct_key = text(name) if name is not None else None
    elif type_node.type == "type_identifier":
        struct_key = text(type_node)        # a typedef of another (possibly struct) alias
    alias = None
    if decl.type == "type_identifier":
        alias = text(decl)
    elif decl.type == "pointer_declarator":
        inner = decl.child_by_field_name("declarator")
        if inner is not None and inner.type == "type_identifier":
            alias = text(inner)
    if alias is not None and struct_key is not None and alias != struct_key:
        info.struct_aliases[alias] = struct_key

    # A plain scalar integer typedef (`typedef unsigned int u32;`). A pointer / array / function
    # declarator is not a scalar integer; a struct typedef is read as a struct above and below.
    if decl.type != "type_identifier":
        return
    base = _norm(text(type_node))
    if "*" in base or not base:
        return
    info.typedefs[text(decl)] = base


def _read_struct(node, text, info: CTypeInfo) -> None:
    name_node = node.child_by_field_name("name")
    body = node.child_by_field_name("body")
    if name_node is None or body is None:
        return
    name = text(name_node)
    fields: Dict[str, str] = {}
    for decl in body.children:
        if decl.type != "field_declaration":
            continue
        ftype = decl.child_by_field_name("type")
        fdecl = decl.child_by_field_name("declarator")
        if ftype is None or fdecl is None:
            continue
        fname = _field_name(fdecl)
        if fname is None:
            continue
        base = _norm(text(ftype))
        if fdecl.type == "pointer_declarator":
            base += " *"
        fields[fname] = base
    if fields:
        existing = info.struct_fields.get(name)
        if existing is not None and existing != fields:
            info.struct_fields[name] = {}        # clash: a name declared two ways is unusable
        else:
            info.struct_fields[name] = fields


def _field_name(decl) -> Optional[str]:
    node = decl
    for _ in range(8):
        if node is None:
            return None
        if node.type == "field_identifier":
            return node.text.decode("utf-8", "replace") if node.text is not None else None
        node = node.child_by_field_name("declarator") or (
            node.named_children[0] if node.named_children else None)
    return None


def _read_macro(node, text, info: CTypeInfo) -> None:
    name_node = node.child_by_field_name("name")
    value_node = node.child_by_field_name("value")
    if name_node is None or value_node is None:
        return
    value = _int_literal(text(value_node))
    if value is not None:
        info.int_macros[text(name_node)] = value


def resolve_int_typedefs(typedefs: Dict[str, str]) -> Dict[str, str]:
    """Map each typedef name to a width the integer model knows, chasing typedef chains; names
    that do not resolve to a modelled integer type are dropped. `png_uint_32 -> unsigned int`,
    `uLong -> uint32_t`; a typedef of a struct or an unknown type resolves to nothing."""
    resolved: Dict[str, str] = {}
    for name in typedefs:
        seen = {name}
        cur = _norm(typedefs[name])
        while cur in typedefs and cur not in seen and len(seen) < 32:
            seen.add(cur)
            cur = _norm(typedefs[cur])
        if is_modelled_int(cur):
            resolved[name] = cur
    return resolved


def merge(infos) -> CTypeInfo:
    """Merge the type facts of several translation units, dropping any typedef / macro / struct
    a file defines differently from another (the same discipline as the escaper pre-pass)."""
    out = CTypeInfo()
    td_clash: set = set()
    mac_clash: set = set()
    struct_clash: set = set()
    alias_clash: set = set()
    for info in infos:
        for k, v in info.typedefs.items():
            if k in out.typedefs and out.typedefs[k] != v:
                td_clash.add(k)
            out.typedefs.setdefault(k, v)
        for k, mv in info.int_macros.items():
            if k in out.int_macros and out.int_macros[k] != mv:
                mac_clash.add(k)
            out.int_macros.setdefault(k, mv)
        for k, fv in info.struct_fields.items():
            if k in out.struct_fields and out.struct_fields[k] != fv:
                struct_clash.add(k)
            out.struct_fields.setdefault(k, fv)
        for k, av in info.struct_aliases.items():
            if k in out.struct_aliases and out.struct_aliases[k] != av:
                alias_clash.add(k)
            out.struct_aliases.setdefault(k, av)
    for k in td_clash:
        out.typedefs.pop(k, None)
    for k in mac_clash:
        out.int_macros.pop(k, None)
    for k in struct_clash:
        out.struct_fields.pop(k, None)
    for k in alias_clash:
        out.struct_aliases.pop(k, None)
    return out


def resolve_struct_key(decl_type: str, struct_fields: Dict[str, Dict[str, str]],
                       struct_aliases: Dict[str, str]) -> Optional[str]:
    """The `struct_fields` key a declared type names, or None. `struct row` -> `row`;
    `png_row_infop` -> (alias) `png_row_info`; a plain struct name is used directly. The
    pointer and qualifiers are stripped; alias chains are chased (bounded)."""
    name = _norm(decl_type).replace("*", " ")
    name = " ".join(name.split())
    seen: set = set()
    for _ in range(16):
        if not name or name in seen:
            return None
        if name in struct_fields:
            return name
        seen.add(name)
        nxt = struct_aliases.get(name)
        if nxt is None:
            return None
        name = nxt
    return None


__all__ = ["CTypeInfo", "collect", "merge", "resolve_int_typedefs", "resolve_struct_key",
           "is_modelled_int"]
