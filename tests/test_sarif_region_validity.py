"""SARIF regions must be 1-based and >= 1 or GitHub code scanning rejects the whole
report (`region.startColumn must be greater than or equal to 1`). Frame stores columns
0-based (tree-sitter `start_point[1]`, 0 also meaning "unknown"), so a finding on an
unindented line used to emit `startColumn: 0`. A `frame scan --sca --iac --format sarif`
merges three independent SARIF emitters (code, dependency, IaC) into one document; these
tests pin that every region any of them writes satisfies the spec's numeric constraints,
including the column-0 and line-0 edge cases."""
from frame.iac.scan import Finding as IacFinding, sarif_results as iac_sarif_results
from frame.sca.scan import sarif_results as sca_sarif_results
from frame.sil.scanner import FrameScanner, _sarif_region


def _check_region(region):
    """The SARIF 2.1.0 region constraints GitHub enforces."""
    assert region["startLine"] >= 1, region
    if "endLine" in region:
        assert region["endLine"] >= region["startLine"], region
    if "startColumn" in region:
        assert region["startColumn"] >= 1, region
    if "endColumn" in region and "startColumn" in region:
        assert region["endColumn"] >= region["startColumn"], region


def _walk_regions(results):
    """Check every physicalLocation.region anywhere in a SARIF results list: result
    locations, relatedLocations and codeFlows -> threadFlows -> locations."""
    seen = 0
    for res in results:
        locs = list(res.get("locations", [])) + list(res.get("relatedLocations", []))
        for cf in res.get("codeFlows", []):
            for tf in cf.get("threadFlows", []):
                locs += tf.get("locations", [])
        for loc in locs:
            region = loc.get("location", loc).get("physicalLocation", {}).get("region")
            if region:
                _check_region(region)
                seen += 1
    return seen


def test_sarif_region_helper_floors_and_rebases():
    # column 0 (unindented / unknown) -> startColumn 1; 0-based 4 -> 1-based 5.
    assert _sarif_region(1, None, 0) == {"startLine": 1, "endLine": 1, "startColumn": 1}
    assert _sarif_region(3, None, 4)["startColumn"] == 5
    assert _sarif_region(0)["startLine"] == 1              # line floored at 1
    assert _sarif_region(10, 5)["endLine"] == 10           # end never below start
    assert "startColumn" not in _sarif_region(5)           # column omitted when not given


def test_code_unindented_secret_yields_valid_startcolumn():
    # The optillm case: a module-level `client = make(api_key="...")` at column 0, and a
    # sibling finding on a 4-space-indented line, exercising the whole code SARIF path.
    src = (
        'client = make(api_key="sk-secretsecretsecretsecret1234567890")\n'
        "def f():\n"
        '    inner = connect(password="hunter2hunter2hunter2hunter2")\n'
    )
    results = FrameScanner(language="python").scan(src, "colbug.py").to_sarif()["runs"][0]["results"]
    cols = [r["locations"][0]["physicalLocation"]["region"].get("startColumn") for r in results]
    assert cols, "expected hardcoded-secret findings"
    assert 1 in cols            # the column-0 line is 1-based column 1 now, not the invalid 0
    assert 5 in cols            # the 4-space-indented line is 1-based column 5
    assert _walk_regions(results) >= len(results)


def test_sca_sarif_results_regions_valid():
    # The dependency emitter points at a file with no region; whatever it emits must pass.
    findings = [{
        "id": "GHSA-xxxx", "severity": "high", "package": "left-pad", "version": "1.0.0",
        "summary": "bad", "fixed": ["1.0.1"], "path": "package-lock.json", "aliases": [],
        "purl": "pkg:npm/left-pad@1.0.0", "score": 7.5, "evidence": "matched", "reachability": {},
    }]
    _walk_regions(sca_sarif_results(type("R", (), {"findings": findings})()))


def _iac_finding(line):
    return IacFinding(
        rule="r", title="t", severity="high", cwe="CWE-1", format="dockerfile",
        resource="res", resource_type="stage", file="Dockerfile", line=line,
        field="user", evidence="matched",
    )


def test_iac_sarif_results_line_floored_at_one():
    # An IaC finding whose line is unknown (0) must still emit startLine >= 1.
    results = iac_sarif_results(type("R", (), {"findings": [_iac_finding(0), _iac_finding(5)]})())
    lines = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in results]
    assert lines == [1, 5]
    _walk_regions(results)
