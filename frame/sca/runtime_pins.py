"""Language-runtime versions a project pins in its own files (not in a built image): read so a
source scan flags a vulnerable runtime the way an image or root-filesystem scan already does
(`frame.sca.runtimes`). Each pin becomes a `DependencyFile` of kind `runtime-pin`, matched
against the same runtime advisories (`frame.sca.runtime_advisories`).

Node.js, from:

  ``.nvmrc`` / ``.node-version``   a bare version
  ``.tool-versions``               the ``nodejs <version>`` line (asdf / mise)
  ``package.json``                 ``engines.node`` when it pins one exact version
  ``Dockerfile``                   ``FROM node:<tag>`` when the tag names one exact version

Only an exact ``MAJOR.MINOR.PATCH`` version is matched. A range (``>=20``, ``^22``, a bare-major
tag ``node:22``, ``lts/*``) names no single release, so it is skipped silently and never guessed
to a version (a real ``engines.node`` is almost always a range).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, List, Tuple

from frame.sca.model import NODEJS, DependencyFile, Package

_EXACT = re.compile(r"\d+\.\d+\.\d+")
_FROM = re.compile(r"^\s*FROM\s+(\S+)", re.I | re.M)
_PIN_FILES = {".nvmrc", ".node-version", ".tool-versions", "package.json"}


def is_pin_file(name: str) -> bool:
    """A file name `read_project_runtimes` reads (so a directory walk can collect them)."""
    return name in _PIN_FILES or is_dockerfile(name)


def is_dockerfile(name: str) -> bool:
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".Dockerfile")


def _exact(spec: str) -> str | None:
    """A bare exact version (optionally `v`-prefixed) as `MAJOR.MINOR.PATCH`, else None."""
    spec = spec.strip().lstrip("vV").strip()
    return spec if _EXACT.fullmatch(spec) else None


def _node_from_docker(tag: str) -> str | None:
    """The exact version a `node:<tag>` image tag names (`26.15.0-alpine3.21` -> `26.15.0`)."""
    tag = tag.split("@", 1)[0]          # drop a @sha256 digest
    return _exact(tag.split("-", 1)[0])


def _node_versions(name: str, text: str) -> Tuple[List[str], List[str]]:
    """(exact versions, unresolved-pin descriptions) a single pin file names for Node.js."""
    exact: List[str] = []
    unresolved: List[str] = []

    def take(spec: str, where: str) -> None:
        v = _exact(spec)
        (exact.append(v) if v else unresolved.append(f"{where} ({spec.strip()})"))

    if name in (".nvmrc", ".node-version"):
        line = next((ln for ln in text.splitlines() if ln.strip()), "")
        if line.strip():
            take(line, name)
    elif name == ".tool-versions":
        for ln in text.splitlines():
            m = re.match(r"\s*(?:nodejs|node)\s+(\S+)", ln)
            if m:
                take(m.group(1), f"{name} nodejs")
    elif name == "package.json":
        try:
            doc = json.loads(text)
        except ValueError:
            return exact, unresolved
        engines = doc.get("engines") if isinstance(doc, dict) else None
        node = engines.get("node") if isinstance(engines, dict) else None
        if isinstance(node, str) and node.strip():
            take(node, "package.json engines.node")
    elif is_dockerfile(name):
        for ref in _FROM.findall(text):
            ref = ref.split("@", 1)[0]          # drop a @sha256 digest before the tag split
            if ref.lower() == "scratch" or ":" not in ref:
                continue
            image, tag = ref.rsplit(":", 1)
            image = image.rsplit("/", 1)[-1]
            if image.lower() != "node":
                continue
            v = _node_from_docker(tag)
            (exact.append(v) if v else unresolved.append(f"{name} FROM node:{tag}"))
    return exact, unresolved


def read_project_runtimes(base: Path, paths: Iterable[Path]) -> Tuple[List[DependencyFile], List[str]]:
    """One `runtime-pin` DependencyFile per exact runtime version a project pins. `paths` are the
    candidate files found under `base` (those `is_pin_file` accepts). A range (`>=20`, a bare-major
    tag, `lts/*`) names no single release and is skipped silently, never guessed — a real
    `engines.node` is almost always a range, so a warning would be noise. The second element is a
    warnings list (always empty for now) so the signature matches the image readers."""
    base = Path(base)
    out: List[DependencyFile] = []
    for path in sorted(paths):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(base).as_posix() if path.is_relative_to(base) else path.name
        exact, _ = _node_versions(path.name, text)
        for version in sorted(set(exact)):
            df = DependencyFile(rel, NODEJS, "runtime-pin")
            df.add(Package(NODEJS, "node", version))
            out.append(df)
    return out, []
