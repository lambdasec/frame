"""The change check (`frame check-change`): learn data invariants from the state before a
change, scan both states, and report only the violations the change newly introduces.

The fixtures are generic C -- a majority of sites follow a convention, so it is learned,
and the change under test either removes a guard (a new violation) or adds one (a fix).
A stable site that already broke the convention is in both scans and must drop out: this
is what keeps the check quiet on a helper that has always indexed without a local bound
check, the class of false alarm a single scan cannot avoid."""

import subprocess

import pytest

from frame.sil import change_check


# A tree where three of three reads guard the index against the size field: the convention
# is learned. `vget_bug` is the only unguarded read -- the change under test adds it.
_GUARDED = """struct Vec { int size; int *items; };
int vget0(struct Vec *v, int i){ if (i >= 0 && i < v->size) return v->items[i]; return -1; }
int vget1(struct Vec *v, int i){ if (i < v->size && i >= 0) return v->items[i]; return -1; }
int vget2(struct Vec *v, int i){ int n = v->size; if (i < n) return v->items[i]; return -1; }
"""
_BUG = "int vget_bug(struct Vec *v, int i){ return v->items[i]; }\n"
# An internal helper that has always indexed without a local bound check -- a stable site
# that breaks the convention in BOTH states, so the change check must never report it.
_HELPER = "void vmove(struct Vec *v, int d, int s){ v->items[d] = v->items[s]; }\n"


def _write(d, name, text):
    (d / name).write_text(text)


def test_change_check_reports_a_newly_removed_guard(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    _write(before, "vec.c", _GUARDED)
    _write(after, "vec.c", _GUARDED + _BUG)
    cc = change_check.run(str(before), str(after), language="c", min_sites=3)
    assert cc.learned >= 1
    assert len(cc.new_findings) == 1
    v = cc.new_findings[0]
    assert v.cwe_id == "CWE-125" and v.procedure == "vget_bug"


def test_change_check_is_silent_when_nothing_newly_breaks(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    # The same tree before and after: a learned rule flags nothing new.
    _write(before, "vec.c", _GUARDED)
    _write(after, "vec.c", _GUARDED)
    cc = change_check.run(str(before), str(after), language="c", min_sites=3)
    assert cc.new_findings == []


def test_change_check_suppresses_a_stable_pre_existing_violation(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    # The unguarded helper is present in both states: a single scan flags it, the change
    # check must not, because it is not what this change introduced. The after file also
    # gains leading lines, so the stable helper's finding shifts line number -- the diff
    # must still match it by its line-independent key, not report it as new.
    _write(before, "vec.c", _GUARDED + _HELPER)
    _write(after, "vec.c", "/* a new leading comment line */\n\n" + _GUARDED + _HELPER + _BUG)
    cc = change_check.run(str(before), str(after), language="c", min_sites=3)
    # Only the newly added unguarded read is reported, never the stable helper.
    procs = {v.procedure for v in cc.new_findings}
    assert procs == {"vget_bug"}
    # A finding's path must be relative to the scanned tree; an absolute path would make
    # every finding look new across the before/after diff (the macOS /var vs /private/var
    # trap).
    assert all(not v.path.startswith("/") for v in cc.new_findings)


def test_change_check_reports_a_fix_as_findings_gone(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    # The change adds the missing guard: the before-only finding is gone, nothing new.
    _write(before, "vec.c", _GUARDED + _BUG)
    _write(after, "vec.c", _GUARDED + _BUG.replace("return v->items[i];",
                                                    "if (i < v->size) return v->items[i]; return -1;"))
    cc = change_check.run(str(before), str(after), language="c", min_sites=3)
    assert cc.new_findings == []
    assert cc.fixed >= 1


# A reintroduced structural bug that no learned invariant covers: the fix added an
# initializer, the change removes it, and the engine's own CWE-457 pass flags the read.
# The before tree mines no invariant at all, so the legacy invariant-only check short-
# circuited and reported nothing; the full-finding diff reports it.
_UNINIT_FIXED = "int compute(int flag){ int x = 0; if (flag > 0) x = 10; return x; }\n"
_UNINIT_BUG = "int compute(int flag){ int x; if (flag > 0) x = 10; return x; }\n"


def test_change_check_reports_a_structural_bug_with_no_invariants(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    _write(before, "c.c", _UNINIT_FIXED)
    _write(after, "c.c", _UNINIT_BUG)
    cc = change_check.run(str(before), str(after), language="c", min_sites=3)
    # Nothing is mined from the before tree, yet the reintroduced uninitialized read is
    # reported because the diff now spans the engine's full finding set.
    assert cc.learned == 0
    assert any(v.cwe_id == "CWE-457" for v in cc.new_findings)
    # The invariant tier is empty: this catch came from the engine, not a learned rule.
    assert cc.new_invariant_findings == []


def test_change_check_invariant_only_mode_skips_structural(tmp_path):
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    _write(before, "c.c", _UNINIT_FIXED)
    _write(after, "c.c", _UNINIT_BUG)
    # Legacy behaviour: only invariant findings are diffed, so the structural bug is missed.
    cc = change_check.run(str(before), str(after), language="c", min_sites=3,
                          invariant_only=True)
    assert cc.new_findings == []


def test_change_check_over_git_refs(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*a):
        subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True)

    git("init", "-q")
    git("config", "user.email", "t@t.t")
    git("config", "user.name", "t")
    _write(repo, "vec.c", _GUARDED)
    git("add", "-A")
    git("commit", "-qm", "before")
    _write(repo, "vec.c", _GUARDED + _BUG)
    git("add", "-A")
    git("commit", "-qm", "after")
    cc = change_check.run_git(str(repo), "HEAD~1", "HEAD", language="c", min_sites=3)
    assert {v.procedure for v in cc.new_findings} == {"vget_bug"}


def test_change_check_git_rejects_a_bad_ref(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True, capture_output=True)
    with pytest.raises(change_check.GitError):
        change_check.run_git(str(repo), "nope-not-a-ref", language="c")
