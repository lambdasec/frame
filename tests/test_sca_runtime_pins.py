"""Project-pinned language runtimes (`frame.sca.runtime_pins`): a source scan reads the Node.js
version a project pins in its own files and matches it against the runtime advisories, the way
an image or root-filesystem scan already does. Only an exact version is matched; a range names
no single release and is reported, never guessed."""

from __future__ import annotations

import json

import pytest

from frame.sca.discover import read_dependencies
from frame.sca.model import NODEJS
from frame.sca.runtime_pins import is_dockerfile, is_pin_file, read_project_runtimes


def _pins(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    paths = [tmp_path / n for n in files]
    return read_project_runtimes(tmp_path, paths)


def test_each_pin_source_yields_the_exact_node_version(tmp_path):
    cases = {
        ".nvmrc": "26.15.0\n",
        ".node-version": "v26.15.0",
        ".tool-versions": "python 3.12.4\nnodejs 26.15.0\n",
        "package.json": json.dumps({"engines": {"node": "26.15.0"}}),
        "Dockerfile": "FROM node:26.15.0-alpine3.21 AS build\nRUN echo hi\n",
    }
    for name, text in cases.items():
        pins, warnings = _pins(tmp_path, {name: text})
        assert warnings == []
        assert [(df.ecosystem, df.kind, df.path, [p.version for p in df.packages.values()])
                for df in pins] == [(NODEJS, "runtime-pin", name, ["26.15.0"])], name
        (tmp_path / name).unlink()


def test_a_v_prefix_and_a_digest_and_a_registry_prefix_are_handled(tmp_path):
    df = "FROM public.ecr.aws/docker/library/node:26.15.0@sha256:deadbeef\n"
    pins, warnings = _pins(tmp_path, {"Dockerfile": df, ".nvmrc": "v26.15.0\n"})
    assert warnings == []
    assert sorted(p.version for pin in pins for p in pin.packages.values()) == ["26.15.0", "26.15.0"]


def test_a_range_or_bare_major_is_skipped_silently_not_guessed(tmp_path):
    pins, warnings = _pins(tmp_path, {
        ".nvmrc": "lts/iron\n",
        "package.json": json.dumps({"engines": {"node": ">=22"}}),
        "Dockerfile": "FROM node:22-alpine\n",
    })
    assert pins == [] and warnings == []       # a range names no single release; never guessed, no noise


def test_a_non_node_base_image_and_scratch_are_ignored(tmp_path):
    pins, warnings = _pins(tmp_path, {"Dockerfile": "FROM scratch\nFROM mynode:1.0\nFROM golang:1.22\n"})
    assert pins == [] and warnings == []


def test_a_dockerfile_with_two_node_stages_yields_both_versions(tmp_path):
    pins, _ = _pins(tmp_path, {"Dockerfile": "FROM node:26.15.0 AS build\nFROM node:26.15.1\n"})
    assert sorted(p.version for pin in pins for p in pin.packages.values()) == ["26.15.0", "26.15.1"]


def test_malformed_package_json_engines_is_skipped_quietly(tmp_path):
    pins, warnings = _pins(tmp_path, {"package.json": "{not json"})
    assert pins == [] and warnings == []
    pins, warnings = _pins(tmp_path, {"package.json": json.dumps({"name": "x"})})   # no engines
    assert pins == [] and warnings == []
    # old npm form: "engines" as an array must not crash (it names no node version)
    pins, warnings = _pins(tmp_path, {"package.json": json.dumps({"engines": ["node >= 0.8"]})})
    assert pins == [] and warnings == []


def test_is_pin_file_names():
    assert is_pin_file(".nvmrc") and is_pin_file("package.json") and is_pin_file("Dockerfile")
    assert is_dockerfile("Dockerfile.prod") and is_dockerfile("api.Dockerfile")
    assert not is_pin_file("server.js") and not is_pin_file("requirements.txt")


def test_read_dependencies_surfaces_project_pins(tmp_path):
    (tmp_path / ".nvmrc").write_text("26.15.0\n")
    (tmp_path / "package.json").write_text(json.dumps({"name": "app", "engines": {"node": ">=22"}}))
    report = read_dependencies(tmp_path)
    node = [f for f in report.files if f.ecosystem == NODEJS and f.kind == "runtime-pin"]
    assert [p.version for f in node for p in f.packages.values()] == ["26.15.0"]   # the exact .nvmrc pin
    assert not any("engines.node" in w for w in report.warnings)                   # the range is skipped silently
