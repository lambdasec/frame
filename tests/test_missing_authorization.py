"""Missing function-level authorization (CWE-862) by the application's own convention.

Among a program's entry-point handlers that touch a resource, when a clear majority are protected
(an authorization gate from an applied pack's `[[auth_gate]]`, or the authenticated caller used to
scope the access) and a minority are not, the unprotected handlers are the ones that skipped the
check their peers apply. This needs no notion of which endpoints are 'meant' to be public: it is
relative to the app's own norm, so an app with no authorization at all stays silent, and a handler
that already carries an idor finding is left to that finding rather than reported twice.

See frame/sil/translator.py `_missing_authorization_checks`, and the `[[auth_gate]]` pack entry
(frame/sil/packs/schema.py, populated in python/flask-auth.toml and python/django.toml)."""

from frame.sil.scanner import FrameScanner


def _cwes(code, name="a.py"):
    return sorted((v.line, v.cwe_id) for v in
                  FrameScanner(language="python", verify=False).scan(code, name).vulnerabilities
                  if v.cwe_id in ("CWE-862", "CWE-639"))


HEAD = ("from flask import Flask, request, jsonify\n"
        "from flask_login import login_required, current_user\n"
        "from flask_sqlalchemy import SQLAlchemy\n"
        "app = Flask(__name__)\n"
        "db = SQLAlchemy(app)\n"
        "class Doc(db.Model): pass\n")

SCOPED_A = ("\n@app.route('/a')\n@login_required\ndef a():\n"
            "    return jsonify(Doc.query.filter_by(owner_id=current_user.id).all())\n")
SCOPED_B = ("\n@app.route('/b')\n@login_required\ndef b():\n"
            "    return jsonify(Doc.query.filter_by(owner_id=current_user.id).all())\n")


def test_ungated_handler_is_flagged_when_peers_are_protected():
    deviant = ("\n@app.route('/c')\ndef c():\n"
               "    return jsonify(Doc.query.filter_by(status='public').all())\n")
    out = _cwes(HEAD + SCOPED_A + SCOPED_B + deviant)
    assert out == [(19, "CWE-862")]


def test_no_authorization_convention_stays_silent():
    # Every handler is ungated and none scopes by the caller: there is no norm to deviate from.
    body = "".join(
        f"\n@app.route('/{n}')\ndef {n}():\n    return jsonify(Doc.query.filter_by(status='x').all())\n"
        for n in ("a", "b", "c"))
    assert _cwes(HEAD + body) == []


def test_a_mutation_endpoint_is_compared_too():
    # A state-changing handler (session.add, no attacker-id select) counts as touching a resource
    # via the resource_modify marker, so it is flagged when its scoped-read peers are protected.
    deviant = ("\n@app.route('/c', methods=['POST'])\ndef c():\n"
               "    d = Doc(name=request.args['n'])\n    db.session.add(d)\n    db.session.commit()\n"
               "    return 'ok'\n")
    out = _cwes(HEAD + SCOPED_A + SCOPED_B + deviant)
    assert out == [(19, "CWE-862")]


def test_a_single_protected_peer_is_not_a_convention():
    # One protected handler is not a strong enough norm (needs >= 2 protected, a strict majority).
    deviant = ("\n@app.route('/c')\ndef c():\n"
               "    return jsonify(Doc.query.filter_by(status='public').all())\n")
    assert _cwes(HEAD + SCOPED_A + deviant) == []


def test_unprotected_majority_is_not_a_convention():
    # Protected handlers must be a strict majority; two ungated against one scoped is not a norm.
    ungated = "".join(
        f"\n@app.route('/u{n}')\ndef u{n}():\n    return jsonify(Doc.query.filter_by(status='x').all())\n"
        for n in (1, 2))
    assert _cwes(HEAD + SCOPED_A + ungated) == []


def test_an_idor_handler_that_deviates_from_siblings_is_surfaced():
    # The deviant handler is itself an idor (attacker id, unscoped) AND skips the ownership check
    # its same-record-type siblings apply. The sibling-view check (grouped by record type, CWE-862)
    # surfaces it distinctly and names the peers that do check -- so it is not buried as just one
    # of many generic idor rows. The global missing-authorization check still steps aside for an
    # idor handler; it is the per-record-type sibling check that reports here, naming the siblings.
    idor = ("\n@app.route('/c')\ndef c():\n"
            "    return jsonify(Doc.query.get(request.args['id']))\n")
    out = _cwes(HEAD + SCOPED_A + SCOPED_B + idor)
    # The sibling finding anchors at the handler (def line 19); the idor at the query sink (line 20).
    assert out == [(19, "CWE-862"), (20, "CWE-639")]


def test_a_gate_decorator_counts_as_protected():
    # The convention can be established by the gate alone (no caller-scoping in the body).
    gated = ("\n@app.route('/a')\n@login_required\ndef a():\n"
             "    return jsonify(Doc.query.filter_by(status='x').all())\n"
             "\n@app.route('/b')\n@login_required\ndef b():\n"
             "    return jsonify(Doc.query.filter_by(status='y').all())\n")
    deviant = ("\n@app.route('/c')\ndef c():\n"
               "    return jsonify(Doc.query.filter_by(status='z').all())\n")
    out = _cwes(HEAD + gated + deviant)
    assert out == [(19, "CWE-862")]


def test_a_handler_touching_no_resource_is_not_flagged():
    # Only handlers that perform a resource / DB operation are compared; a plain endpoint is not.
    deviant = "\n@app.route('/c')\ndef c():\n    return jsonify({'ok': True})\n"
    assert _cwes(HEAD + SCOPED_A + SCOPED_B + deviant) == []


# -- the authorization gate is pack data, not hardcoded --------------------------------------------

import pytest  # noqa: E402

from frame.sil.packs.loader import load_pack_file  # noqa: E402
from frame.sil.packs.schema import PackError  # noqa: E402


def test_auth_gate_is_validated_strictly(tmp_path):
    p = tmp_path / "bad.toml"
    p.write_text('[pack]\nname = "x"\nlanguage = "python"\n\n[[auth_gate]]\ndecorator = ["a.b"]\nnope = 1\n')
    with pytest.raises(PackError):
        load_pack_file(p)


def test_an_auth_gate_needs_a_decorator(tmp_path):
    p = tmp_path / "empty.toml"
    p.write_text('[pack]\nname = "x"\nlanguage = "python"\n\n[[auth_gate]]\n')
    with pytest.raises(PackError):
        load_pack_file(p)


def test_a_project_defined_gate_establishes_the_convention(tmp_path):
    # A team's own authorization decorator, taught via a project pack, makes gated handlers count as
    # protected -- so the feature is driven by pack data, with no framework name special-cased.
    (tmp_path / ".frame" / "packs").mkdir(parents=True)
    (tmp_path / ".frame" / "packs" / "acme.toml").write_text(
        '[pack]\nname = "acme"\nlanguage = "python"\ndescription = "acme auth"\n\n'
        '[[auth_gate]]\ndecorator = ["acme.auth.require_user"]\n')
    app = ("from flask import Flask, jsonify\nfrom acme.auth import require_user\n"
           "from flask_sqlalchemy import SQLAlchemy\napp = Flask(__name__)\n"
           "db = SQLAlchemy(app)\nclass Doc(db.Model): pass\n"
           "@app.route('/a')\n@require_user\ndef a():\n    return jsonify(Doc.query.filter_by(k='a').all())\n"
           "@app.route('/b')\n@require_user\ndef b():\n    return jsonify(Doc.query.filter_by(k='b').all())\n"
           "@app.route('/c')\ndef c():\n    return jsonify(Doc.query.filter_by(k='c').all())\n")
    (tmp_path / "app.py").write_text(app)
    run = FrameScanner(language="python", verify=False).scan_directory(str(tmp_path), None, project_root=str(tmp_path))
    cwes = [v.cwe_id for f in run for v in f.vulnerabilities if v.cwe_id == "CWE-862"]
    assert cwes == ["CWE-862"]       # only the ungated handler c deviates from the gated peers


# -- sibling-view authorization check (CWE-862, grouped by record type) --------------------
# Compares only handlers that act on the SAME record/model type and names the siblings that
# enforce a check, so the deviant one stands apart from the generic access-control rows. See
# frame/sil/translator.py `_sibling_authorization_checks`.

MULTI_HEAD = ("from flask import Flask, request, jsonify\n"
              "from flask_login import login_required, current_user\n"
              "from flask_sqlalchemy import SQLAlchemy\n"
              "app = Flask(__name__)\n"
              "db = SQLAlchemy(app)\n"
              "class Meeting(db.Model): pass\n"
              "class Doc(db.Model): pass\n")


def _scan_multi(*views):
    code = MULTI_HEAD + "".join(views)
    r = FrameScanner(language="python", verify=False).scan(code, "views.py")
    return [v for v in r.vulnerabilities if v.cwe_id == "CWE-862"]


def test_sibling_check_flags_the_deviant_and_names_the_siblings():
    # The real pgeu shape: every Meeting handler is login-gated (so the shared auth gate cannot
    # distinguish them, and the program-wide check stays silent), but two scope the record by the
    # caller and one (meeting_ical) does not. Only the per-record-type sibling check fires -- on
    # meeting_ical, naming the Meeting peers that enforce the check. The unrelated, scoped Doc
    # handler is a different record type: not a sibling, not flagged.
    m1 = ("\n@app.route('/m1')\n@login_required\ndef _meeting():\n"
          "    return jsonify(Meeting.query.filter_by(members=current_user.id).all())\n")
    m2 = ("\n@app.route('/m2')\n@login_required\ndef meeting_proxy():\n"
          "    return jsonify(Meeting.query.filter_by(members=current_user.id).all())\n")
    deviant = ("\n@app.route('/ical')\n@login_required\ndef meeting_ical():\n"
               "    return jsonify(Meeting.query.get(request.args['id']))\n")
    unrelated = ("\n@app.route('/d')\n@login_required\ndef d1():\n"
                 "    return jsonify(Doc.query.filter_by(owner_id=current_user.id).all())\n")
    out = _scan_multi(m1, m2, deviant, unrelated)
    assert [v.procedure for v in out] == ["meeting_ical"]
    desc = out[0].description
    assert "Meeting" in desc and "_meeting" in desc and "meeting_proxy" in desc
    assert "d1" not in desc            # a different record type is not a sibling


def test_sibling_check_is_silent_for_a_lone_handler_on_a_record_type():
    # A record type with a single handler has no convention to deviate from, whatever the peers on
    # other types do. Every handler is login-gated so the program-wide check is silent; the lone
    # Doc handler (which fetches by an attacker id) is not flagged by the Meeting majority.
    m1 = ("\n@app.route('/m1')\n@login_required\ndef m1():\n"
          "    return jsonify(Meeting.query.filter_by(members=current_user.id).all())\n")
    m2 = ("\n@app.route('/m2')\n@login_required\ndef m2():\n"
          "    return jsonify(Meeting.query.filter_by(members=current_user.id).all())\n")
    lone_doc = ("\n@app.route('/d')\n@login_required\ndef d1():\n"
                "    return jsonify(Doc.query.get(request.args['id']))\n")
    assert [v.procedure for v in _scan_multi(m1, m2, lone_doc)] == []


def test_sibling_check_credits_a_check_in_a_delegated_helper():
    # The real pgeu shape: one view holds the ownership check inline, another delegates it to a
    # same-file helper, and the deviant has neither. The delegating view must NOT be false-flagged
    # (its check lives in the helper), and only meeting_ical is reported.
    helper = ("\ndef _check(meeting):\n"
              "    if not meeting.members.filter(id=current_user.id).exists():\n"
              "        abort(403)\n    return meeting\n")
    delegating = ("\n@app.route('/m')\n@login_required\ndef meeting_view():\n"
                  "    m = Meeting.query.get(request.args['id'])\n"
                  "    return jsonify(_check(m))\n")
    inline = ("\n@app.route('/p')\n@login_required\ndef meeting_proxy():\n"
              "    m = Meeting.query.get(request.args['id'])\n"
              "    if not m.members.filter(id=current_user.id).exists():\n"
              "        abort(403)\n    return jsonify(m)\n")
    deviant = ("\n@app.route('/i')\n@login_required\ndef meeting_ical():\n"
               "    m = Meeting.query.get(request.args['id'])\n    return jsonify(m)\n")
    out = _scan_multi(helper, delegating, inline, deviant)
    assert [v.procedure for v in out] == ["meeting_ical"]
    desc = out[0].description
    assert "meeting_view" in desc and "meeting_proxy" in desc


# -- handler recognition: star-imported views ----------------------------------------------------
# frame/sil/frontends/python_frontend.py `_record_registrations`: a bare handler name a `from m
# import *` binds is recorded as a registration ref the project step resolves. (The companion
# change in frame/sil/translator.py -- a pack `origin` entry point such as a model Manager/QuerySet
# receiver tags entry_kinds but brings no client data, so it is not an attacker-reachable handler
# for the consistency check -- is exercised through the real-app validation, not a unit repro: a
# Manager method is recognised as a manager-origin entry only in a fuller project than this.)

_NOTE_VIEWS = (
    "from django.shortcuts import get_object_or_404, render\n"
    "from django.contrib.auth.decorators import login_required\n"
    "from shop.models import Note\n"
    "@login_required\n"
    "def view_note(request, note_id):\n"
    "    note = get_object_or_404(Note, id=note_id)\n"
    "    if note.owner_id != request.user.id:\n        raise Exception()\n"
    "    return render(request, 'n.html', {'note': note})\n"
    "@login_required\n"
    "def leak_note(request, note_id):\n"
    "    note = get_object_or_404(Note, id=note_id)\n"
    "    return render(request, 'n.html', {'note': note})\n")

_NOTE_MODEL = ("from django.db import models\n"
               "class Note(models.Model):\n"
               "    owner = models.ForeignKey('auth.User', on_delete=models.CASCADE)\n")


def _build(root, files):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)


def _flagged(root):
    run = FrameScanner(language="python", verify=False).scan_directory(
        str(root), None, project_root=str(root))
    return sorted({v.procedure for f in run for v in f.vulnerabilities
                   if v.cwe_id in ("CWE-862", "CWE-639")})


def test_star_imported_view_registered_via_url_is_recognised(tmp_path):
    # `from shop.views import *` then `url(r'...', leak_note)`: the handler is a bare name the
    # wildcard import binds. The project step resolves it (ProjectIndex star-import bindings), so
    # the deviant view is flagged -- before the fix no handler was recognised and nothing fired.
    _build(tmp_path, {
        "shop/__init__.py": "", "shop/models.py": _NOTE_MODEL, "shop/views.py": _NOTE_VIEWS,
        "shop/urls.py": ("from django.conf.urls import url\nfrom shop.views import *\n"
                         "urlpatterns = [url(r'^v/(?P<note_id>[0-9]+)/$', view_note),\n"
                         "               url(r'^l/(?P<note_id>[0-9]+)/$', leak_note)]\n")})
    assert _flagged(tmp_path) == ["leak_note"]       # view_note scopes to the caller; leak_note does not
