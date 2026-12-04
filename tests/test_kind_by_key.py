"""A pack sink rule's `kind_by_key`: request data written under one key of an object argument is a
different kind. MongoDB's `$where` (and `$function` / `$accumulator`) run their string as
JavaScript on the server, so a request value there is code injection (CWE-94), while a request
value in a plain field of the same query is NoSQL injection (CWE-943)."""

import pytest

from frame.sil.packs import schema
from frame.sil.scanner import FrameScanner

_APP = ("const express = require('express')\nconst app = express()\n{imp}\n"
        "app.get('/r/:id', async (req, res) => {{\n  const id = req.params.id\n"
        "  res.json(await {coll}.find({query}))\n}})\n")


def _cwes(code):
    r = FrameScanner(language="javascript", verify=False).scan(code, "app.js")
    assert not r.errors, r.errors
    return {v.cwe_id for v in r.vulnerabilities}


@pytest.mark.parametrize("imp, coll", [
    ("const db = require('marsdb')\nconst reviews = new db.Collection('reviews')", "reviews"),
    ("const { MongoClient } = require('mongodb')\nconst reviews = new MongoClient('u').db('d').collection('r')",
     "reviews"),
])
@pytest.mark.parametrize("query, cwe", [
    ("{ $where: 'this.product == ' + id }", "CWE-94"),
    ("{ $where: 'this.stock > 0', product: id }", "CWE-943"),
])
def test_where_runs_as_javascript(imp, coll, query, cwe):
    found = _cwes(_APP.format(imp=imp, coll=coll, query=query))
    assert cwe in found
    assert found & {"CWE-94", "CWE-943"} == {cwe}


def test_kind_by_key_names_known_sink_kinds():
    data = {"pack": {"name": "x", "language": "javascript"},
            "sink": [{"call": ["x.find"], "kind": "nosql", "kind_by_key": {"$where": "javascript_please"}}]}
    with pytest.raises(Exception, match="kind_by_key"):
        schema.parse_pack(data, "test")
