"""Calls on values of the project's own Java classes take the project method's declared return
type in a directory scan (`frame/sil/java_project_types.py`): WebGoat's
`var connection = dataSource.getConnection()` with `dataSource` a `LessonDataSource` that
implements `javax.sql.DataSource`. A class two files declare, or a method whose overloads return
different types, gives no type; a file scanned alone is unchanged."""

from frame.sil.java_project_types import collect, return_type
from frame.sil.scanner import FrameScanner
from frame.sil.specs.java_specs import JAVA_RETURN_TYPES

_CONTROLLER = '''package app.web;

import app.db.{cls};
import org.springframework.web.bind.annotation.*;

@RestController
public class Servers {{
  private final {cls} dataSource;

  public Servers({cls} dataSource) {{ this.dataSource = dataSource; }}

  @GetMapping("/servers")
  public void sort(@RequestParam String column) throws Exception {{
    try (var connection = dataSource.getConnection()) {{
      try (var statement = connection.prepareStatement("select * from servers order by " + column)) {{
        statement.executeQuery();
      }}
    }}
  }}
}}
'''

_OVERRIDES = '''package app.db;

import java.sql.Connection;
import java.sql.SQLException;
import javax.sql.DataSource;

public abstract class LessonDataSource implements DataSource {
  private final DataSource original;
  protected LessonDataSource(DataSource original) { this.original = original; }
  @Override
  public Connection getConnection() throws SQLException { return original.getConnection(); }
}
'''

_INHERITS = '''package app.db;

import javax.sql.DataSource;

public abstract class PooledSource implements DataSource {
}
'''


def _scan(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    results = FrameScanner(verify=False).scan_directory(str(tmp_path), None)
    return {(r.filename.rsplit("/", 1)[-1], v.cwe_id) for r in results for v in r.vulnerabilities}


def test_a_project_override_types_the_call(tmp_path):
    found = _scan(tmp_path, {"src/app/db/LessonDataSource.java": _OVERRIDES,
                             "src/app/web/Servers.java": _CONTROLLER.format(cls="LessonDataSource")})
    assert ("Servers.java", "CWE-89") in found


def test_a_method_inherited_from_a_library_supertype(tmp_path):
    found = _scan(tmp_path, {"src/app/db/PooledSource.java": _INHERITS,
                             "src/app/web/Servers.java": _CONTROLLER.format(cls="PooledSource")})
    assert ("Servers.java", "CWE-89") in found


def test_the_file_alone_is_unchanged(tmp_path):
    p = tmp_path / "Servers.java"
    p.write_text(_CONTROLLER.format(cls="LessonDataSource"))
    r = FrameScanner(verify=False).scan_file(str(p))
    assert "CWE-89" not in {v.cwe_id for v in r.vulnerabilities}


def test_ambiguous_classes_and_overloads_give_no_type(tmp_path):
    a = tmp_path / "a" / "Repo.java"
    b = tmp_path / "b" / "Repo.java"
    c = tmp_path / "c" / "Store.java"
    a.parent.mkdir()
    b.parent.mkdir()
    c.parent.mkdir()
    a.write_text("package a;\nimport java.sql.Connection;\npublic class Repo { public Connection open() { return null; } }\n")
    b.write_text("package b;\npublic class Repo { public String open() { return null; } }\n")
    c.write_text("package c;\nimport java.sql.Connection;\npublic class Store {\n"
                 "  public Connection get(int i) { return null; }\n  public String get(String s) { return s; }\n"
                 "  public <T> T any() { return null; }\n}\n")
    parser = FrameScanner(language="java")._make_frontend("java").parser
    classes = collect([a, b, c], parser)
    assert "Repo" not in classes                           # two files declare it
    assert "get" not in classes["Store"]["returns"]        # overloads disagree
    assert "any" not in classes["Store"]["returns"]        # a type variable is no class
    assert return_type(classes, "Store", "get", JAVA_RETURN_TYPES) is None
