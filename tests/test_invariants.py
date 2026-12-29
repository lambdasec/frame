"""Invariants as data (frame/sil/invariants.py): `[[invariant]]` pack entries the engine checks on
every scan with no model. Each broken case is paired with the nearest code that keeps the rule."""

import pytest

from frame.sil.packs import PackError, PackSet
from frame.sil.scanner import FrameScanner


def _pack(tmp_path, language, body, name="inv.toml"):
    p = tmp_path / name
    p.write_text(f'[pack]\nname = "invariants"\nlanguage = "{language}"\ndescription = "test"\n\n{body}')
    return str(p)


def _scan(tmp_path, filename, source, pack):
    f = tmp_path / filename
    f.write_text(source)
    res = FrameScanner(packs=[pack]).scan_file(str(f))
    found = [v for v in res.vulnerabilities if (v.sink_type or "").startswith("invariant:")]
    notes = [w for w in res.warnings if "invariant " in w]
    return found, notes


QTY = """[[invariant]]
id = "order-quantity-positive"
kind = "bound"
field = "quantity"
model = "Order"
min = 1
"""

FLASK = """\
from flask import Flask, request, abort
from models import Order, Cart
app = Flask(__name__)

@app.route("/order", methods=["POST"])
def place():
    qty = int(request.form["qty"])
    order = Order.objects.get(id=request.form["id"])
    order.quantity = qty
    order.save()
    Order.objects.create(quantity=qty)
    return "ok"

@app.route("/order/checked", methods=["POST"])
def place_checked():
    qty = int(request.form["qty"])
    if qty < 1:
        abort(400)
    order = Order.objects.get(id=request.form["id"])
    order.quantity = qty
    order.save()
    return "ok"

@app.route("/cart", methods=["POST"])
def cart():
    qty = int(request.form["qty"])
    c = Cart.objects.get(id=request.form["id"])
    c.quantity = qty
    c.save()
    return "ok"

@app.route("/copy", methods=["POST"])
def copy():
    order = Order.objects.get(id=request.form["id"])
    other = Order.objects.get(id=request.form["other"])
    order.quantity = other.quantity - 1
    order.save()
    return "ok"
"""


def test_a_bound_on_a_model_field_python(tmp_path):
    found, notes = _scan(tmp_path, "app.py", FLASK, _pack(tmp_path, "python", QTY))
    lines = sorted(v.line for v in found)
    assert lines == [9, 11]                      # place: the assignment and the keyword argument
    v = next(v for v in found if v.line == 9)
    assert v.procedure == "place" and v.cwe_id == "CWE-1284" and v.evidence == "solver-verified"
    assert "order-quantity-positive" in v.description and "= 0" in v.description
    assert v.witness and "0" in v.witness
    # place_checked refuses qty < 1 (proved, silent); Cart is not an Order (no site); `copy` stores
    # a value read from storage, which the engine cannot say the caller chooses (a warning)
    assert all(v.procedure not in ("place_checked", "cart", "copy") for v in found)
    assert any(":36:" in n and "Undecided in copy" in n for n in notes)


def test_a_bound_in_javascript_lets_nan_through(tmp_path):
    src = """\
const express = require('express');
const app = express();
app.post('/order', async (req, res) => {
  const qty = Number(req.body.qty);
  if (qty < 1) return res.status(400).send('no');
  const order = await Order.findOne({ id: req.body.id });
  order.quantity = qty;
  await order.save();
  res.send('ok');
});
app.post('/order2', async (req, res) => {
  const qty = Number(req.body.qty);
  if (!(qty >= 1)) return res.status(400).send('no');
  await Order.create({ quantity: qty });
  res.send('ok');
});
"""
    found, _ = _scan(tmp_path, "app.js", src, _pack(tmp_path, "javascript", QTY))
    assert [v.line for v in found] == [7]
    assert "NaN" in found[0].description        # NaN fails `qty < 1` and is stored


def test_a_bound_in_java_through_a_setter(tmp_path):
    src = """\
import org.springframework.web.bind.annotation.*;
@RestController
public class Svc {
  @PostMapping("/order")
  public String place(@RequestParam int qty, @RequestParam long id) {
    Order order = repo.findById(id);
    order.setQuantity(qty);
    repo.save(order);
    return "ok";
  }
  @PostMapping("/order2")
  public String placeChecked(@RequestParam int qty, @RequestParam long id) {
    if (qty < 1 || qty > 100) {
      throw new IllegalArgumentException("qty");
    }
    Order order = repo.findById(id);
    order.setQuantity(qty);
    repo.save(order);
    return "ok";
  }
}
"""
    pack = _pack(tmp_path, "java", QTY.replace("min = 1", "min = 1\nmax = 100"))
    found, _ = _scan(tmp_path, "Svc.java", src, pack)
    assert [(v.line, v.procedure) for v in found] == [(7, "Svc.place")]


STATUS = """[[invariant]]
id = "ship-after-payment"
kind = "guarded"
field = "status"
value = "shipped"
guarded_by = "paid"
description = "an order ships only once it is paid"
"""

SHIP = """\
from flask import Flask, request, abort
from models import Order
app = Flask(__name__)

@app.route("/ship", methods=["POST"])
def ship():
    order = Order.objects.get(id=request.form["id"])
    order.status = "shipped"
    order.save()
    return "ok"

@app.route("/ship/checked", methods=["POST"])
def ship_checked():
    order = Order.objects.get(id=request.form["id"])
    if not order.paid:
        abort(409)
    order.status = "shipped"
    order.save()
    return "ok"

@app.route("/cancel", methods=["POST"])
def cancel():
    order = Order.objects.get(id=request.form["id"])
    order.status = "cancelled"
    order.save()
    return "ok"
"""


def test_a_state_a_write_requires(tmp_path):
    found, _ = _scan(tmp_path, "app.py", SHIP, _pack(tmp_path, "python", STATUS))
    assert [(v.line, v.procedure) for v in found] == [(8, "ship")]
    v = found[0]
    assert v.cwe_id == "CWE-841" and "an order ships only once it is paid" in v.description


def test_a_guarded_call_and_a_function_scope(tmp_path):
    src = """\
from flask import Flask, request, abort
from payments import gateway
app = Flask(__name__)

@app.route("/refund", methods=["POST"])
def refund():
    gateway.refund(request.form["charge"])
    return "ok"

@app.route("/admin/refund", methods=["POST"])
def admin_refund():
    gateway.refund(request.form["charge"])
    return "ok"
"""
    body = """[[invariant]]
id = "refund-only-delivered"
kind = "guarded"
call = ["*.refund"]
guarded_by = "delivered"
function = ["refund"]
severity = "high"
"""
    found, _ = _scan(tmp_path, "app.py", src, _pack(tmp_path, "python", body))
    assert [(v.procedure, v.severity.value) for v in found] == [("refund", "high")]


def test_no_invariant_pack_no_value_facts(tmp_path, monkeypatch):
    seen = []
    from frame.sil import translator as tr
    orig = tr.SILTranslator.translate_program

    def spy(self):
        seen.append(getattr(self, "record_value_facts", None))
        return orig(self)
    monkeypatch.setattr(tr.SILTranslator, "translate_program", spy)
    f = tmp_path / "app.py"
    f.write_text(FLASK)
    FrameScanner().scan_file(str(f))
    assert seen == [False]                     # a plain scan never pays for the value facts


@pytest.mark.parametrize("body, error", [
    ('id = "a"\nkind = "bound"\nfield = "q"\n', "min` or `max"),
    ('id = "a"\nkind = "bound"\nmin = 1\n', "needs `field`"),
    ('id = "a"\nkind = "bound"\nfield = "q"\nmin = 2\nmax = 1\n', "min is above max"),
    ('id = "a"\nkind = "bound"\nfield = "q"\nmin = "1"\n', "must be a number"),
    ('id = "a"\nkind = "guarded"\nfield = "s"\n', "needs `guarded_by`"),
    ('id = "a"\nkind = "guarded"\nguarded_by = "p"\n', "`field` or `call`"),
    ('id = "a"\nkind = "guarded"\ncall = ["x.y"]\nvalue = "v"\nguarded_by = "p"\n', "value goes with field"),
    ('id = "a"\nkind = "guarded"\nfield = "s"\nguarded_by = "("\n', "not a valid pattern"),
    ('id = "a"\nkind = "limit"\nfield = "q"\n', "kind must be one of"),
    ('id = "a b"\nkind = "bound"\nfield = "q"\nmin = 1\n', "id must be a name"),
    ('id = "a"\nkind = "bound"\nfield = "q.r"\nmin = 1\n', "field must be a name"),
    ('id = "a"\nkind = "bound"\nfield = "q"\nmin = 1\ncwe = "1284"\n', "cwe must look like"),
    ('id = "a"\nkind = "bound"\nfield = "q"\nmin = 1\nwhere = "x"\n', "where"),
])
def test_invariants_are_validated(tmp_path, body, error):
    with pytest.raises(PackError, match=error):
        PackSet.build([_pack(tmp_path, "python", "[[invariant]]\n" + body)], builtin=False)


def test_invariants_are_code_packs_only(tmp_path):
    # Not for IaC / policy packs.
    with pytest.raises(PackError, match="invariants are checked for"):
        PackSet.build([_pack(tmp_path, "terraform", QTY)], builtin=False)
    # bound / guarded belong to the OO languages; a C pack's invariant must be `requires`.
    with pytest.raises(PackError, match="must be a `requires` rule"):
        PackSet.build([_pack(tmp_path, "c", QTY)], builtin=False)
    with pytest.raises(PackError, match="used twice"):
        PackSet.build([_pack(tmp_path, "python", QTY + "\n" + QTY)], builtin=False)


# ---- C / C++ `requires` data invariants -------------------------------------------------

PDATA_RULE = """[[invariant]]
id = "pdata-heap-only-when-len-negative"
kind = "requires"
operation = "free"
subject = "pdata"
when = { var = "len", op = "lt", value = 0 }
cwe = "CWE-415"
description = "pdata is owned heap memory only when len is negative"
"""

_STRUCT = "struct S { int len; char *pdata; };\n"


def test_c_requires_flags_a_free_outside_the_tag_condition(tmp_path):
    src = _STRUCT + "void bad(struct S *s){ if (s->len >= 0) { free(s->pdata); } }\n"
    found, _ = _scan(tmp_path, "bad.c", src, _pack(tmp_path, "c", PDATA_RULE))
    assert len(found) == 1
    assert found[0].cwe_id == "CWE-415"
    assert found[0].sink_type == "invariant:pdata-heap-only-when-len-negative"
    assert found[0].evidence == "solver-verified"


def test_c_requires_is_silent_when_the_tag_condition_holds(tmp_path):
    src = _STRUCT + "void good(struct S *s){ if (s->len < 0) { free(s->pdata); } }\n"
    found, _ = _scan(tmp_path, "good.c", src, _pack(tmp_path, "c", PDATA_RULE))
    assert found == []


def test_c_requires_ignores_a_free_of_a_different_field(tmp_path):
    src = ("struct S { int len; char *pdata; char *other; };\n"
           "void f(struct S *s){ if (s->len >= 0) { free(s->other); } }\n")
    found, _ = _scan(tmp_path, "other.c", src, _pack(tmp_path, "c", PDATA_RULE))
    assert found == []


def test_c_requires_is_undecided_when_the_guard_variable_is_absent(tmp_path):
    # A free with no condition on `len` cannot be judged against the tag; a warning,
    # never a hard finding.
    src = _STRUCT + "void f(struct S *s){ free(s->pdata); }\n"
    found, notes = _scan(tmp_path, "plain.c", src, _pack(tmp_path, "c", PDATA_RULE))
    assert found == []
    assert any("pdata-heap-only-when-len-negative" in n for n in notes)


REFCOUNT_RULE = """[[invariant]]
id = "free-buffer-only-at-zero-refs"
kind = "requires"
operation = "free"
subject = "buffer"
when = { var = "refcount", op = "eq", value = 0, required = true }
cwe = "CWE-416"
description = "the buffer is freed only when refcount == 0"
"""

_OBJ = "struct Obj { int refcount; char *buffer; };\n"


def test_c_requires_required_flags_a_missing_check(tmp_path):
    # With `required`, a free that never establishes the condition is the bug, not a warning.
    src = _OBJ + "void release(struct Obj *o){ free(o->buffer); }\n"
    found, _ = _scan(tmp_path, "unsafe.c", src, _pack(tmp_path, "c", REFCOUNT_RULE))
    assert len(found) == 1
    assert found[0].cwe_id == "CWE-416" and found[0].evidence == "solver-verified"


def test_c_requires_required_flags_a_wrong_check(tmp_path):
    src = _OBJ + "void release(struct Obj *o){ if (o->refcount >= 0) { free(o->buffer); } }\n"
    found, _ = _scan(tmp_path, "wrong.c", src, _pack(tmp_path, "c", REFCOUNT_RULE))
    assert len(found) == 1 and found[0].cwe_id == "CWE-416"


def test_c_requires_required_is_silent_when_the_check_holds(tmp_path):
    src = _OBJ + "void release(struct Obj *o){ if (o->refcount == 0) { free(o->buffer); } }\n"
    found, _ = _scan(tmp_path, "safe.c", src, _pack(tmp_path, "c", REFCOUNT_RULE))
    assert found == []


def test_c_requires_scopes_to_named_functions(tmp_path):
    rule = PDATA_RULE + 'function = ["release"]\n'
    src = (_STRUCT
           + "void release(struct S *s){ if (s->len >= 0) { free(s->pdata); } }\n"
           + "void other(struct S *s){ if (s->len >= 0) { free(s->pdata); } }\n")
    found, _ = _scan(tmp_path, "scoped.c", src, _pack(tmp_path, "c", rule))
    assert len(found) == 1
    assert found[0].procedure.split("#")[0].endswith("release")


@pytest.mark.parametrize("body, error", [
    ('id = "a"\nkind = "requires"\noperation = "free"\nsubject = "p"\n', "invariant needs `when"),
    ('id = "a"\nkind = "requires"\nsubject = "p"\nwhen = { var = "n", op = "lt", value = 0 }\n', "operation must be"),
    ('id = "a"\nkind = "requires"\noperation = "free"\nwhen = { var = "n", op = "lt", value = 0 }\n', "subject must be"),
    ('id = "a"\nkind = "requires"\noperation = "free"\nsubject = "p"\nwhen = { var = "n", op = "between", value = 0 }\n', "op must be one of"),
    ('id = "a"\nkind = "requires"\noperation = "free"\nsubject = "p"\nwhen = { var = "n", op = "lt", value = "x" }\n', "value must be an integer"),
    ('id = "a"\nkind = "requires"\noperation = "free"\nsubject = "p"\nfield = "q"\nwhen = { var = "n", op = "lt", value = 0 }\n', "for bound / guarded"),
    ('id = "a"\nkind = "requires"\noperation = "free"\nsubject = "p"\nwhen = { var = "n", op = "lt", value = 0, required = "yes" }\n', "required must be true or false"),
])
def test_c_requires_validation(tmp_path, body, error):
    with pytest.raises(PackError, match=error):
        PackSet.build([_pack(tmp_path, "c", "[[invariant]]\n" + body)], builtin=False)


GET_STRING_RULE = """[[invariant]]
id = "get-string-requires-is-string"
kind = "requires"
operation = "call"
call = ["json_get_string"]
when = { holds = "json_is_string" }
cwe = "CWE-843"
description = "json_get_string requires a json_is_string type check"
"""

_DECLS = "int json_is_string(void *x);\nconst char* json_get_string(void *x);\n"


def test_c_requires_call_flags_a_cast_without_its_type_check(tmp_path):
    src = _DECLS + "const char* f(void *x){ return json_get_string(x); }\n"
    found, _ = _scan(tmp_path, "unsafe.c", src, _pack(tmp_path, "c", GET_STRING_RULE))
    assert len(found) == 1
    assert found[0].cwe_id == "CWE-843"
    assert found[0].sink_type == "invariant:get-string-requires-is-string"


def test_c_requires_call_is_silent_after_the_type_check(tmp_path):
    src = _DECLS + "const char* f(void *x){ if (json_is_string(x)) { return json_get_string(x); } return 0; }\n"
    found, _ = _scan(tmp_path, "safe.c", src, _pack(tmp_path, "c", GET_STRING_RULE))
    assert found == []


def test_c_requires_call_validation(tmp_path):
    # operation = "call" needs `call`, not `subject`.
    bad = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "call"\n'
           'subject = "x"\nwhen = { holds = "chk" }\n')
    with pytest.raises(PackError, match="subject is for operation"):
        PackSet.build([_pack(tmp_path, "c", bad)], builtin=False)
    # operation = "free" may not use `call`.
    bad2 = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "free"\n'
            'subject = "p"\ncall = ["x"]\nwhen = { var = "n", op = "lt", value = 0 }\n')
    with pytest.raises(PackError, match="call is for operation"):
        PackSet.build([_pack(tmp_path, "c", bad2)], builtin=False)
    # holds must be a predicate name.
    bad3 = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "call"\n'
            'call = ["f"]\nwhen = { holds = "a b" }\n')
    with pytest.raises(PackError, match="holds must be the name"):
        PackSet.build([_pack(tmp_path, "c", bad3)], builtin=False)


INIT_RANGE_RULE = """[[invariant]]
id = "data-read-within-length"
kind = "requires"
operation = "read"
subject = "data"
when = { op = "lt", bound = "length" }
cwe = "CWE-908"
description = "data[i] is initialized only for i < length"
"""

_ARR_STRUCT = "struct S { int length; int data[64]; };\n"


def test_c_requires_read_flags_an_unbounded_index(tmp_path):
    src = _ARR_STRUCT + "int get(struct S *s, int i){ return s->data[i]; }\n"
    found, _ = _scan(tmp_path, "unsafe.c", src, _pack(tmp_path, "c", INIT_RANGE_RULE))
    assert len(found) == 1
    assert found[0].cwe_id == "CWE-908"
    assert found[0].sink_type == "invariant:data-read-within-length"


def test_c_requires_read_is_silent_under_a_length_bound(tmp_path):
    src = _ARR_STRUCT + "int get(struct S *s, int i){ if (i >= 0 && i < s->length) { return s->data[i]; } return -1; }\n"
    found, _ = _scan(tmp_path, "safe.c", src, _pack(tmp_path, "c", INIT_RANGE_RULE))
    assert found == []


def test_c_requires_read_ignores_a_different_array(tmp_path):
    src = ("struct S { int length; int other[64]; };\n"
           "int get(struct S *s, int i){ return s->other[i]; }\n")
    found, _ = _scan(tmp_path, "x.c", src, _pack(tmp_path, "c", INIT_RANGE_RULE))
    assert found == []


REQ_PDATA_RULE = PDATA_RULE.replace(
    'when = { var = "len", op = "lt", value = 0 }',
    'when = { var = "len", op = "lt", value = 0, required = true }')


def test_c_requires_decides_a_path_with_several_separate_facts(tmp_path):
    """Two nested guards put two separate facts on the path. The verdict must decide it, not
    fall over: the path condition was once splatted into the binary `And` constructor, which
    raised on any path of two or more facts and silently turned every such site into
    'unknown' -- so the engine never decided a realistically guarded free."""
    src = (_STRUCT
           + "void r(struct S *s, int ok){ if (ok) { if (s->len < 0) { free(s->pdata); } } }\n")
    found, _ = _scan(tmp_path, "multi.c", src, _pack(tmp_path, "c", REQ_PDATA_RULE))
    assert found == []                                 # guarded on the only path that frees


def test_c_requires_read_is_safe_under_a_short_circuit_and_guard(tmp_path):
    """A read in the RHS of `i < length && arr[i]` runs only when the bound holds (short
    circuit), so it is safe even though it is written inside the condition, not the body."""
    src = (_ARR_STRUCT
           + "int get(struct S *s, int i){ return (i >= 0 && i < s->length && s->data[i]); }\n")
    found, _ = _scan(tmp_path, "sc.c", src, _pack(tmp_path, "c", INIT_RANGE_RULE))
    assert found == []


def test_c_requires_follows_a_local_copy_of_the_guard_field(tmp_path):
    """A guard written on a local copy of the field (`cur = s->len; if (cur < 0) ...`) is
    grounded back to the field, so the copy-guarded free is safe and the unguarded one is
    still flagged."""
    safe = _STRUCT + "void r(struct S *s){ int cur = s->len; if (cur < 0) { free(s->pdata); } }\n"
    assert _scan(tmp_path, "copy_ok.c", safe, _pack(tmp_path, "c", REQ_PDATA_RULE, "a.toml"))[0] == []
    bug = _STRUCT + "void r(struct S *s){ int cur = s->len; (void)cur; free(s->pdata); }\n"
    found, _ = _scan(tmp_path, "copy_bug.c", bug, _pack(tmp_path, "c", REQ_PDATA_RULE, "b.toml"))
    assert len(found) == 1 and found[0].sink_type == "invariant:pdata-heap-only-when-len-negative"


def test_c_requires_follows_a_copy_through_a_macro_cast_of_a_reassigned_local(tmp_path):
    """A field reached through a macro cast and saved in a local that is reassigned later in
    the same function (the save-old-length idiom: `old = HDR(p)->len; if (old<0)
    free(HDR(p)->buf); HDR(p)->len = 0;`) is grounded back to the field flow-sensitively:
    the copy is live at the guarded free before the field is overwritten, so the free is
    safe, while an unguarded free of the same field is still flagged. Generic: it matches
    any field whose base is a complex expression, not a named macro."""
    rule = REQ_PDATA_RULE.replace('subject = "pdata"', 'subject = "buf"').replace(
        "pdata-heap-only-when-len-negative", "buf-heap-only-when-len-negative")
    decls = "#define HDR(p) ((struct H*)(p))\nstruct H { int len; char *buf; };\n"
    safe = decls + ("void r(void *p){ int old = HDR(p)->len; if (old < 0) {"
                    " free(HDR(p)->buf); } HDR(p)->len = 0; }\n")
    assert _scan(tmp_path, "mcopy_ok.c", safe, _pack(tmp_path, "c", rule, "a.toml"))[0] == []
    bug = decls + "void r(void *p){ free(HDR(p)->buf); HDR(p)->len = 0; }\n"
    found, _ = _scan(tmp_path, "mcopy_bug.c", bug, _pack(tmp_path, "c", rule, "b.toml"))
    assert len(found) == 1 and found[0].sink_type == "invariant:buf-heap-only-when-len-negative"


_MACRO_DECLS = "#define IS_STR(x) ((x)->type == 1)\nstruct J { int type; char *s; };\nconst char* json_get_string(struct J *x){ return x->s; }\n"
MACRO_RULE = GET_STRING_RULE.replace('when = { holds = "json_is_string" }',
                                     'when = { holds = "IS_STR" }')


def test_c_requires_recognises_a_function_like_macro_predicate(tmp_path):
    """A function-like macro predicate (`IS_STR(x)`) is expanded before it reaches the path,
    so its name is gone; the check is still recognised from the expansion constraining the
    argument. The guarded call is safe, the unchecked one is flagged."""
    safe = _MACRO_DECLS + "const char* f(struct J *x){ if (IS_STR(x)) { return json_get_string(x); } return 0; }\n"
    assert _scan(tmp_path, "m_ok.c", safe, _pack(tmp_path, "c", MACRO_RULE, "a.toml"))[0] == []
    bug = _MACRO_DECLS + "const char* f(struct J *x){ return json_get_string(x); }\n"
    found, _ = _scan(tmp_path, "m_bug.c", bug, _pack(tmp_path, "c", MACRO_RULE, "b.toml"))
    assert len(found) == 1 and found[0].cwe_id == "CWE-843"


def test_c_requires_type_guard_survives_an_unrelated_accessor_call(tmp_path):
    """A type guard in a compound condition (`if (!json_is_string(a) || !json_is_string(b))
    return;`) must still protect the accessor on `b` even though an accessor call on `a`
    runs in between: that call does not change whether `b` has the checked type, so its pure
    predicate fact must not be havoced. Generic: it holds for any predicate over an object
    the intervening call does not receive."""
    decls = ("int json_is_string(void *x);\nconst char* json_get_string(void *x);\n")
    safe = decls + ("const char* f(void *a, void *b){ if (!json_is_string(a) || "
                    "!json_is_string(b)) return 0; const char *x = json_get_string(a);"
                    " return json_get_string(b); }\n")
    assert _scan(tmp_path, "g_ok.c", safe, _pack(tmp_path, "c", GET_STRING_RULE, "a.toml"))[0] == []
    bug = decls + "const char* f(void *a, void *b){ return json_get_string(b); }\n"
    found, _ = _scan(tmp_path, "g_bug.c", bug, _pack(tmp_path, "c", GET_STRING_RULE, "b.toml"))
    assert len(found) == 1 and found[0].cwe_id == "CWE-843"


def test_c_requires_read_validation(tmp_path):
    # a `bound` condition is read-only.
    bad = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "free"\n'
           'subject = "p"\nwhen = { op = "lt", bound = "length" }\n')
    with pytest.raises(PackError, match="`bound` condition is for operation"):
        PackSet.build([_pack(tmp_path, "c", bad)], builtin=False)
    # bound must be a field name.
    bad2 = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "read"\n'
            'subject = "data"\nwhen = { op = "lt", bound = "a.b" }\n')
    with pytest.raises(PackError, match="bound must be a sibling field"):
        PackSet.build([_pack(tmp_path, "c", bad2)], builtin=False)


LIFETIME_RULE = """[[invariant]]
id = "obj-must-not-outlive-zone"
kind = "requires"
operation = "lifetime"
establish = { call = "msgpack_unpack", holder = 4, referent = 3 }
free = { call = "msgpack_zone_free", referent = 0 }
cwe = "CWE-416"
description = "an unpacked object references the zone's memory"
"""

_LIFETIME_DECLS = (
    "void msgpack_unpack(char *d, int n, void *x, void *zone, void *obj);\n"
    "void msgpack_zone_free(void *zone);\n"
    "void print_obj(void *obj);\n"
)


def test_c_requires_lifetime_flags_use_after_free_through_a_reference(tmp_path):
    src = _LIFETIME_DECLS + (
        "void run(char *d, int n, void *zone, void *obj) {\n"
        "    msgpack_unpack(d, n, 0, zone, obj);\n"
        "    msgpack_zone_free(zone);\n"
        "    print_obj(obj);\n"
        "}\n")
    found, _ = _scan(tmp_path, "unsafe.c", src, _pack(tmp_path, "c", LIFETIME_RULE))
    assert len(found) == 1
    assert found[0].cwe_id == "CWE-416"
    assert found[0].sink_type == "invariant:obj-must-not-outlive-zone"


def test_c_requires_lifetime_is_silent_when_the_holder_is_used_before_the_free(tmp_path):
    src = _LIFETIME_DECLS + (
        "void run(char *d, int n, void *zone, void *obj) {\n"
        "    msgpack_unpack(d, n, 0, zone, obj);\n"
        "    print_obj(obj);\n"
        "    msgpack_zone_free(zone);\n"
        "}\n")
    found, _ = _scan(tmp_path, "safe.c", src, _pack(tmp_path, "c", LIFETIME_RULE))
    assert found == []


def test_c_requires_lifetime_is_silent_on_mutually_exclusive_branches(tmp_path):
    src = _LIFETIME_DECLS + (
        "void run(char *d, int n, void *zone, void *obj, int mode) {\n"
        "    msgpack_unpack(d, n, 0, zone, obj);\n"
        "    if (mode) { msgpack_zone_free(zone); } else { print_obj(obj); }\n"
        "}\n")
    found, _ = _scan(tmp_path, "branch.c", src, _pack(tmp_path, "c", LIFETIME_RULE))
    assert found == []


@pytest.mark.parametrize("body, error", [
    ('id = "a"\nkind = "requires"\noperation = "lifetime"\nsubject = "x"\n'
     'establish = { call = "u", holder = 1, referent = 0 }\nfree = { call = "f", referent = 0 }\n',
     "subject is not used by operation"),
    ('id = "a"\nkind = "requires"\noperation = "lifetime"\n'
     'free = { call = "f", referent = 0 }\n', "establish"),
    ('id = "a"\nkind = "requires"\noperation = "lifetime"\n'
     'establish = { call = "u", holder = -1, referent = 0 }\nfree = { call = "f", referent = 0 }\n',
     "holder must be a 0-based"),
])
def test_c_requires_lifetime_validation(tmp_path, body, error):
    with pytest.raises(PackError, match=error):
        PackSet.build([_pack(tmp_path, "c", "[[invariant]]\n" + body)], builtin=False)


def test_requires_rejected_in_an_oo_pack(tmp_path):
    body = ('[[invariant]]\nid = "a"\nkind = "requires"\noperation = "free"\n'
            'subject = "p"\nwhen = { var = "n", op = "lt", value = 0 }\n')
    with pytest.raises(PackError, match="for c / cpp packs"):
        PackSet.build([_pack(tmp_path, "python", body)], builtin=False)


def test_a_hunt_check_becomes_an_entry_the_engine_refutes(tmp_path):
    """`learn` turns a refuted check from a hunt into an entry; the saved pack loads and a scan with
    no model reports the same flaw, and stops once the code refuses the value."""
    from frame.sil import invariants
    from frame.sil.cli import save_invariants
    f = tmp_path / "app.py"
    f.write_text(FLASK)
    sc = FrameScanner()
    sc.collect_programs = True
    sc.scan_directory(str(tmp_path), None, project_root=str(tmp_path))
    prog = next(p for p in sc._hunt_programs if "place" in p.procedures)
    check = {"name": "place", "line": 9, "kind": "lower_bound", "var": "qty", "bound": 1,
             "verdict": "refuted"}
    entry = invariants.learn(prog, "place", check, {"mechanism": "missing_limit", "cwe": "CWE-1284",
                                                    "invariant": "an order holds at least one item"})
    assert entry is not None
    assert (entry["kind"], entry["field"], entry["min"], entry["function"]) == ("bound", "quantity", 1, ["place"])
    assert entry["id"] == "place-quantity-missing-limit"
    # a line that is no write gives no entry
    assert invariants.learn(prog, "place", {**check, "line": 7}, {}) is None
    out = tmp_path / ".frame" / "packs" / "invariants.toml"
    written = save_invariants(str(out), [{**entry, "language": "python", "file": "app.py"}])
    assert written == [str(out)]
    # saving again keeps one entry per id
    save_invariants(str(out), [{**entry, "language": "python", "file": "app.py"}])
    assert out.read_text().count("[[invariant]]") == 1
    PackSet.build([str(out)], builtin=False)
    f.unlink()
    found, _ = _scan(tmp_path, "app.py", FLASK, str(out))
    assert [(v.procedure, v.line) for v in found] == [("place", 9), ("place", 11)]
    fixed = FLASK.replace('    qty = int(request.form["qty"])\n    order = Order.objects.get(id=request.form["id"])\n'
                          '    order.quantity = qty\n    order.save()\n    Order.objects.create',
                          '    qty = int(request.form["qty"])\n    if qty < 1:\n        abort(400)\n'
                          '    order = Order.objects.get(id=request.form["id"])\n'
                          '    order.quantity = qty\n    order.save()\n    Order.objects.create', 1)
    assert fixed != FLASK
    found, _ = _scan(tmp_path, "app.py", fixed, str(out))
    assert found == []


def test_saving_refuses_a_pack_with_other_entries(tmp_path):
    from frame.sil.cli import save_invariants
    p = tmp_path / "mixed.toml"
    p.write_text('[pack]\nname = "x"\nlanguage = "python"\n\n[[auth_gate]]\ndecorator = ["login_required"]\n')
    with pytest.raises(ValueError, match="more than invariants"):
        save_invariants(str(p), [{"id": "a", "kind": "bound", "field": "q", "min": 1, "language": "python"}])


def test_a_full_scan_names_stale_invariants(tmp_path):
    """An entry that meets no write on a full scan checks nothing (a renamed function or field):
    the scan says so instead of passing silently."""
    import json
    import subprocess
    import sys
    app = tmp_path / "app"
    app.mkdir()
    (app / "app.py").write_text(FLASK)
    body = QTY + '\n[[invariant]]\nid = "gone"\nkind = "bound"\nfield = "quantity"\nmin = 1\nfunction = ["renamed"]\n'
    pack = _pack(tmp_path, "python", body)
    r = subprocess.run([sys.executable, "-m", "frame.sil.cli", "scan", str(app), "--pack", pack,
                        "--root", str(app), "--format", "json"], capture_output=True, text=True)
    data = json.loads(r.stdout)
    assert data["invariants"] == {"checked": 2, "stale": ["gone"]}
    assert "met no write" in r.stderr and "gone" in r.stderr


def test_the_hunt_learns_entries_from_engine_backed_findings(tmp_path):
    """Only a business-logic finding whose refuted check names a write becomes an entry, and only
    when the entry is refuted on the code again; the hunt's summary carries them."""
    from frame.sil.cli import hunt_summary
    from frame.sil.hunt_tools import HuntContext
    from frame.sil.llm_hunt import _learned_invariants, build_index
    (tmp_path / "app.py").write_text(FLASK)
    sc = FrameScanner()
    sc.collect_programs = True
    results = sc.scan_directory(str(tmp_path), None, project_root=str(tmp_path))
    findings = [v for r in results for v in r.vulnerabilities]
    index = build_index(sc._hunt_programs, findings, str(tmp_path))
    ctx = HuntContext(index, sc._hunt_programs, str(tmp_path), "python", findings)
    fact = {"name": "place", "line": 9, "kind": "lower_bound", "var": "qty", "bound": 1, "verdict": "refuted"}
    hunt = [
        {"handler": "place", "file": "app.py", "hunt_class": "limits", "mechanism": "missing_limit",
         "invariant": "quantity >= 1", "engine_fact": fact},
        {"handler": "place", "file": "app.py", "hunt_class": "limits", "mechanism": "missing_limit",
         "engine_fact": dict(fact)},                                   # the same rule twice: two ids
        {"handler": "place_checked", "file": "app.py", "hunt_class": "limits", "mechanism": "missing_limit",
         "engine_fact": {**fact, "name": "place_checked", "line": 20}},  # holds there: not saved
        {"handler": "place", "file": "app.py", "hunt_class": "limits", "mechanism": "missing_limit"},
        {"handler": "place", "file": "app.py", "hunt_class": "authz", "engine_fact": fact},
    ]
    learned = _learned_invariants(ctx, hunt)
    assert [e["id"] for e in learned] == ["place-quantity-missing-limit", "place-quantity-missing-limit-2"]
    assert learned[0]["language"] == "python" and learned[0]["file"] == "app.py"
    assert learned[0]["cwe"] == "CWE-1284" and learned[0]["description"] == "quantity >= 1"
    summary = hunt_summary({"stop": "finished", "units": [], "invariants": learned})
    assert summary["invariants"] == learned
