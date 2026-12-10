"""The examples in examples/ run as their READMEs say: each command, on a copy of the example,
offline from its recorded data, prints the lines the README shows. A change that alters what a
user would see breaks this test instead of silently outdating the docs."""

import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def frame(cwd: Path, env: dict, *args: str) -> str:
    proc = subprocess.run([sys.executable, "-m", "frame.cli", *args], cwd=cwd, env=env,
                          capture_output=True, text=True, timeout=600)
    return proc.stdout + proc.stderr


def _session_example(work, script, args=(), browser=False):
    """Bound the complete walkthrough separately from each browser operation.

    A Chromium launch plus several 15s operations can legitimately exceed 60s
    on a loaded host. A timeout still fails and kills this test's process group.
    """
    command = [sys.executable, script, *args]
    proc = subprocess.Popen(command, cwd=work, env={**os.environ, "PYTHONPATH": str(ROOT)},
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=os.name == "posix")
    try:
        out, err = proc.communicate(timeout=180 if browser else 30)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        pytest.fail(f"local session walkthrough timed out: {out}{err}")
    return subprocess.CompletedProcess(command, proc.returncode, out, err)


def test_pentest_sessions_walkthrough(tmp_path):
    work = tmp_path / "pentest_sessions"
    shutil.copytree(EXAMPLES / "pentest_sessions", work)
    proc = subprocess.run([sys.executable, "demo.py"], cwd=work,
                          env={**os.environ, "PYTHONPATH": str(ROOT)},
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    readme = (work / "README.md").read_text()
    lines = proc.stdout.strip().splitlines()
    assert len(lines) == 5
    assert all(line in readme for line in lines)


def test_pentest_authorization_walkthrough(tmp_path):
    work = tmp_path / "pentest_sessions"
    shutil.copytree(EXAMPLES / "pentest_sessions", work)
    proc = subprocess.run([sys.executable, "authz_demo.py"], cwd=work,
                          env={**os.environ, "PYTHONPATH": str(ROOT)},
                          capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    readme = (work / "README.md").read_text()
    assert proc.stdout.strip().splitlines() == [
        "Protected: protected",
        "Vulnerable: confirmed",
        "Tenant protected: protected",
        "Tenant vulnerable: confirmed",
        "Write protected: protected",
        "Write vulnerable: confirmed",
        "Linked handler: get_object (app.py)",
        "Expired owner: inconclusive",
    ]
    assert all(line in readme for line in proc.stdout.strip().splitlines())


def test_pentest_runtime_phases_walkthrough(tmp_path):
    work = tmp_path / "pentest_sessions"
    shutil.copytree(EXAMPLES / "pentest_sessions", work)
    proc = subprocess.run([sys.executable, "runtime_demo.py"], cwd=work,
                          env={**os.environ, "PYTHONPATH": str(ROOT)},
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    readme = (work / "README.md").read_text()
    assert proc.stdout.strip().splitlines() == [
        "Nominated missing_authorization: confirmed",
        "Replay: confirmed",
        "Fix retest: fixed",
        "Surface: reached=1 untested_reached=0",
        "Managed run: alice,bob",
        "OOB callback: confirmed",
        "Workflow vulnerable invariant held: False",
        "Workflow safe invariant held: True",
        "Campaign confirmed then reopened: 1",
    ]
    assert all(line in readme for line in proc.stdout.strip().splitlines())


def test_pentest_browser_walkthrough(tmp_path):
    pytest.importorskip("playwright.sync_api")
    work = tmp_path / "pentest_sessions"
    shutil.copytree(EXAMPLES / "pentest_sessions", work)
    proc = _session_example(work, "browser_demo.py", browser=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    readme = (work / "README.md").read_text()
    lines = proc.stdout.strip().splitlines()
    assert len(lines) == 6
    assert all(line in readme for line in lines)


@pytest.mark.parametrize("browser", [False, True], ids=["http", "browser"])
def test_pentest_agent_walkthrough(tmp_path, browser):
    if browser:
        pytest.importorskip("playwright.sync_api")
    work = tmp_path / "pentest_sessions"
    shutil.copytree(EXAMPLES / "pentest_sessions", work)
    proc = _session_example(work, "agent_demo.py", args=["--browser"] if browser else [], browser=browser)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    readme = (work / "README.md").read_text()
    lines = proc.stdout.strip().splitlines()
    assert len(lines) == 7
    assert all(line in readme for line in lines)


@pytest.fixture
def express(tmp_path):
    work = tmp_path / "sca-express"
    shutil.copytree(EXAMPLES / "sca-express", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"),
           "FRAME_REGISTRY_CACHE": str(work / "offline-registry"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    out = frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories")
    assert "1 files" in out, out
    return work, env


def test_sca_express_walkthrough(express):
    work, env = express
    readme = (work / "README.md").read_text()
    shown = [
        (("deps",), ["127 packages, 3 direct", "npm: 127 distinct packages (3 direct, 76 dev only)"]),
        (("deps", "--vulns"), ["37 known vulnerabilities:",
                               "lodash@4.17.20 (direct, called) GHSA-35jh-r3h4-6jhm: Command Injection in lodash",
                               "calls lodash.template at app.js:8", "calls lodash.template at app.js:14"]),
        (("scan", ".", "--sca"), ["template_injection", "app.js:8:8", "Scanned 1 file: 1 finding (1 high)",
                                  "tainted: GHSA-35jh-r3h4-6jhm reached by attacker data at app.js:8 (solver-verified)"]),
        (("deps", "--vulns", "--plan"), ["express 4.17.1 -> 4.20.0: raise the project's requirement",
                                         "qs 6.7.0 -> 6.16.1: override"]),
        (("deps", "--vulns", "--plan", "--registry"), [
            "Upgrade plan (14 packages):", "express 4.17.1 -> 4.22.3: raise the project's requirement",
            "nanoid@3.3.3: leaves the tree", "qs 6.7.0 -> 6.16.1: re-lock to it (admitted by the solved upgrades)",
            "mocha 10.2.0 -> 12.0.0 [major]", '+    "express": "4.22.3",', '+    "lodash": "~4.18.1"']),
        (("deps", "--licenses"), ["Licences: 51 packages, 51 acceptable, 0 violation(s), 0 unknown"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out, (args, line, out[-2000:])
            assert line in readme, f"README does not show {line!r}"
    assert "override" not in frame(work, env, "deps", "--vulns", "--plan", "--registry").split("Edits")[0]
    import json
    vex = json.loads(frame(work, env, "deps", "--vex", "openvex"))
    assert len(vex["statements"]) == 37 and all(s["status"] == "affected" for s in vex["statements"])
    sbom = json.loads(frame(work, env, "deps", "--sbom", "cyclonedx"))
    assert sbom["specVersion"] == "1.6" and len(sbom["components"]) == 127


def _example(tmp_path, name):
    work = tmp_path / name
    shutil.copytree(EXAMPLES / name, work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "1 files" in frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories")
    return work, env


def test_java_mitigation_walkthrough(tmp_path):
    work, env = _example(tmp_path, "java-mitigation")
    readme = (work / "README.md").read_text()
    out = frame(work, env, "deps", "--vulns")
    for line in ["12 known vulnerabilities:",
                 "mitigation (partial): disable message lookups (log4j2.formatMsgNoLookups=true): APPLIED at Dockerfile:7 (Dockerfile ENV)",
                 "caveat: does NOT mitigate CVE-2021-45046 (GHSA-7rjr-3q55-vv33)",
                 "mitigation (complete): enable fastjson safeMode, which disables autoType completely: not found"]:
        assert line in out and line in readme, line
    gateway = frame(work, env, "deps", "gateway", "--vulns")
    for line in ["2 known vulnerabilities:",
                 "mitigation (complete): disable the Cloud Foundry actuator endpoints (management.cloudfoundry.enabled=false): "
                 "not found; set one of management.cloudfoundry.enabled=false (application.properties / .yml, -D, --argument, "
                 "or MANAGEMENT_CLOUDFOUNDRY_ENABLED=false)",
                 "mitigation (complete): disable the Gateway actuator endpoint (management.endpoint.gateway.enabled=false), "
                 "through which the SpEL injection is reached: APPLIED at src/main/resources/application.yml:12 (application.yml)"]:
        assert line in gateway and line in readme, (line, gateway)
    dry = frame(work, env, "deps", "--vulns", "--mitigate")
    assert "+fastjson.parser.safeMode=true" in dry and not (work / "src/main/resources/fastjson.properties").exists()
    assert dry.count("+fastjson.parser.safeMode=true") == 1          # two advisories, one setting, written once
    applied = frame(work, env, "deps", "--vulns", "--mitigate", "--apply")
    line = ("Applied and confirmed by re-reading the project: com.alibaba:fastjson@1.2.80 GHSA-crf3-v9rr-v7hj, "
            "com.alibaba:fastjson@1.2.80 GHSA-pv7h-hx5h-mgfj, "
            "org.springframework.boot:spring-boot-actuator-autoconfigure@2.6.3 GHSA-g5h3-w546-pj7f")
    assert line in applied and line in readme
    assert (work / "pom.xml").read_text() == (EXAMPLES / "java-mitigation" / "pom.xml").read_text()   # no upgrade


def test_adapt_werkzeug_plan(tmp_path):
    """The plan runs offline; the rollback and the adaptation need pip and a model, and are
    exercised live in tests/test_sca_adapt.py."""
    work, env = _example(tmp_path, "adapt-werkzeug")
    readme = (work / "README.md").read_text()
    out = frame(work, env, "deps", "--vulns", "--plan")
    for line in ["8 known vulnerabilities:",
                 "werkzeug 2.2.3 -> 3.1.9 [major]: raise the project's requirement  [requirements.txt; fixes 8]",
                 "-werkzeug==2.2.3", "+werkzeug==3.1.9"]:
        assert line in out and line in readme, line


def test_secrets_walkthrough(tmp_path):
    work = tmp_path / "secrets"
    shutil.copytree(EXAMPLES / "secrets", work, ignore=shutil.ignore_patterns("demo"))
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    subprocess.run([sys.executable, "make_demo.py"], cwd=work, check=True, capture_output=True)
    out = frame(work, env, "scan", "demo")
    readme = (work / "README.md").read_text()
    for line in ["demo/billing.js:3:22", "Hardcoded Stripe live secret or restricted key (Stripe format: stripe-live-key)",
                 "demo/deploy.py:6:12", "Hardcoded GitHub token", "demo/deploy.py:11:44",
                 "Hardcoded OpenAI API key (OpenAI format: openai-api-key)", "demo/deploy.py:14:42",
                 "Hardcoded AWS access key ID (AWS format: aws-access-key-id)", "Location: demo/checks.py:9:4  (test code)",
                 "Scanned 3 files: 5 findings (4 critical, 1 low)"]:
        assert line in out and line in readme, line
    demo = (work / "demo" / "deploy.py").read_text().splitlines()
    assert "IOSFODNN7EXAMPLE" in demo[16] and demo[18].startswith("# A rotated token")   # the README's lines 17, 19
    shutil.rmtree(work / "demo")
    subprocess.run([sys.executable, "make_demo.py", "--history"], cwd=work, check=True, capture_output=True)
    out = frame(work, env, "history", "demo")
    for line in ["4 credential(s) in the history",
                 "Stripe Stripe live secret or restricted key: sk_l... (32 characters) added in 4996bdfefbcd billing.js:3 "
                 "(not in the current tree, still in the history)",
                 "AWS AWS access key ID: AKIA... (20 characters) added in 4996bdfefbcd deploy.py:14 (still in the current tree)"]:
        assert line in out and line in readme, (line, out)


@pytest.mark.skipif(os.environ.get("FRAME_SECRETS_LIVE") != "1",
                    reason="live: set FRAME_SECRETS_LIVE=1 (sends the demo's fake tokens to their providers)")
def test_secrets_verified_with_the_providers(tmp_path):
    work = tmp_path / "secrets"
    shutil.copytree(EXAMPLES / "secrets", work, ignore=shutil.ignore_patterns("demo"))
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    subprocess.run([sys.executable, "make_demo.py"], cwd=work, check=True, capture_output=True)
    out = frame(work, env, "scan", "demo", "--verify-secrets")
    readme = (work / "README.md").read_text()
    for line in ["Verified: rejected by api.stripe.com (revoked or expired)",
                 "Verified: rejected by api.github.com (revoked or expired)",
                 "Verified: rejected by api.openai.com (revoked or expired)",
                 "Verified: not verified (no check for this format)",
                 "Scanned 3 files: 5 findings (1 critical, 4 low)"]:
        assert line in out and line in readme, (line, out)


def test_the_repository_holds_no_token_shaped_string():
    """The secrets example assembles its tokens at run time; nothing committed may hold one."""
    from frame.sil.secret_formats import find
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    hits = []
    for f in tracked:
        p = ROOT / f
        if p.suffix in (".py", ".js", ".ts", ".java", ".cs", ".c", ".cpp", ".toml", ".json", ".md", ".yml") and p.is_file():
            for i, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if find(line):
                    hits.append(f"{f}:{i}")
    assert not hits, hits


def test_ai_apps_walkthrough():
    readme = (EXAMPLES / "ai-apps" / "README.md").read_text()
    frameworks = ROOT / "benchmarks" / "exemplars" / "frameworks"
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    for app, summary in [("python/llm-sdks/vulnerable", "Scanned 1 file: 5 findings (2 critical, 3 medium)"),
                         ("javascript/llm-sdks/vulnerable", "Scanned 1 file: 3 findings (1 critical, 2 medium)"),
                         ("python/mcp-servers/vulnerable", "Scanned 1 file: 2 findings (2 critical)"),
                         ("javascript/mcp-servers/vulnerable", "Scanned 1 file: 2 findings (2 critical)"),
                         ("python/llm-context/vulnerable", "Scanned 1 file: 3 findings (1 critical, 2 medium)"),
                         ("javascript/llm-context/vulnerable", "Scanned 1 file: 3 findings (1 critical, 2 medium)"),
                         ("python/mcp-tool-metadata/vulnerable", "Scanned 1 file: 2 findings (1 high, 1 medium)"),
                         ("javascript/mcp-tool-metadata/vulnerable", "Scanned 1 file: 2 findings (1 high, 1 medium)")]:
        out = frame(frameworks, env, "scan", app, "--root", ".")
        assert summary in out and summary in readme, (app, out[-600:])
        for line in [ln.strip() for ln in out.splitlines() if ln.strip().startswith(("Location:", "Description:"))]:
            assert line.replace(str(frameworks) + "/", "") in readme or "Description" in line, line
        safe = frame(frameworks, env, "scan", app.replace("vulnerable", "safe"), "--root", ".")
        assert "0 findings" in safe, (app, safe[-400:])
    out = frame(frameworks, env, "inventory", "python/mcp-servers")
    for line in ["tool disk_usage (vulnerable/server.py:11): shell", "tool find_ticket (vulnerable/server.py:16): database"]:
        assert line in out and line in readme, (line, out)


def test_container_image_walkthrough(tmp_path):
    work = tmp_path / "container-image"
    shutil.copytree(EXAMPLES / "container-image", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "14 files" in frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories",
                              "--ecosystems", "Debian:12,Alpine:v3.18,PyPI,npm,Maven,Go,crates.io,Rocky Linux:9,Red Hat:enterprise_linux:9,"
                              "Red Hat:enterprise_linux:10,Azure Linux:3,openSUSE:Leap 15.6,SUSE:Linux Enterprise 15 SP6,Wolfi")
    readme = (work / "README.md").read_text()
    shown = [
        (("deps", "--rootfs", "alpine-3.18.0", "--rootfs", "debian-12.0"),
         ["alpine-3.18.0:/lib/apk/db/installed  (Alpine:v3.18 installed): 10 packages, direct unknown",
          "debian-12.0:/var/lib/dpkg/status  (Debian:12 installed): 63 packages, direct unknown"]),
        (("deps", "--rootfs", "alpine-3.18.0", "--vulns"),
         ["22 known vulnerabilities:", "CRITICAL busybox@1.36.0-r9 (os package) ALPINE-CVE-2022-48174",
          "HIGH     musl@1.2.4-r0 (os package) ALPINE-CVE-2025-26519"]),
        (("deps", "--rootfs", "debian-12.0", "--vulns"), ["202 known vulnerabilities:"]),
        (("deps", "--rootfs", "rocky-9.4", "--vulns"),
         ["rocky-9.4:/var/lib/rpm/rpmdb.sqlite  (Rocky Linux:9 installed): 8 packages, direct unknown",
          "43 known vulnerabilities:",
          "CRITICAL openssl@1:3.0.7-27.el9 (os package) RLSA-2026:1473: Important: openssl security update; "
          "fixed in 1:3.5.1-7.el9_7  [rocky-9.4:/var/lib/rpm/rpmdb.sqlite]"]),
        (("deps", "--rootfs", "ubi-9.4", "--vulns"),
         ["ubi-9.4:/var/lib/rpm/rpmdb.sqlite  (Red Hat:enterprise_linux:9 installed): 9 packages, direct unknown",
          "46 known vulnerabilities:"]),
        (("deps", "--rootfs", "ubi-10.0", "--vulns"),
         ["ubi-10.0:/usr/lib/sysimage/rpm/rpmdb.sqlite  (Red Hat:enterprise_linux:10 installed): 12 packages, direct unknown",
          "58 known vulnerabilities:"]),
        (("deps", "--rootfs", "azl-3.0", "--vulns"),
         ["azl-3.0:/var/lib/rpm/rpmdb.sqlite  (Azure Linux:3 installed): 13 packages, direct unknown",
          "42 known vulnerabilities:"]),
        (("deps", "--rootfs", "leap-15.6", "--vulns"),
         ["leap-15.6:/usr/lib/sysimage/rpm/Packages.db  (openSUSE:Leap 15.6 installed): 11 packages, direct unknown",
          "31 known vulnerabilities:"]),
        (("deps", "--rootfs", "sles-15.6", "--vulns"),
         ["sles-15.6:/usr/lib/sysimage/rpm/Packages.db  (SUSE:Linux Enterprise 15 SP6 installed): 15 packages, direct unknown",
          "33 known vulnerabilities:",
          "CRITICAL libopenssl3@3.1.4-150600.5.39.1 (os package) SUSE-SU-2026:0312-1"]),
        (("deps", "--rootfs", "wolfi-python", "--vulns"),
         ["wolfi-python:/lib/apk/db/installed  (Wolfi installed): 77 packages, direct unknown", "39 known vulnerabilities:",
          "binutils@2.47-r2 (os package) CGA-9gj8-gjxv-82qf: CVE-2026-6844, GHSA-p33j-xffm-gxj7, CGA-fp47-6j6h-hj89"]),
        (("deps", "--rootfs", "app-image", "--vulns"),
         ["app-image:/usr/local/lib/python3.12/site-packages  (PyPI image): 7 packages, direct unknown",
          "app-image:/app/node_modules  (npm image): 51 packages, direct unknown",
          "warning: app-image: 2 language package(s) installed by the OS package manager are covered by the "
          "distribution's advisories", "274 known vulnerabilities:",
          "app-image:/usr/local/bin/svc-go  (Go image): 2 packages, direct unknown",
          "app-image:/usr/local/bin/svc-rust  (crates.io image): 1 packages, direct unknown",
          "UNKNOWN  stdlib@1.21.0 (dependency, called) GO-2025-4010: Insufficient validation of bracketed IPv6 "
          "hostnames in net/url; fixed in 1.24.8  [app-image:/usr/local/bin/svc-go]",
          "contains net/url.Parse (linked into the binary)",
          "CRITICAL org.apache.commons:commons-text@1.9 (dependency) GHSA-599f-7c49-w659"]),
        (("deps", "--rootfs", "app-image", "--vulns", "--plan"),
         ["org.apache.commons:commons-text 1.9 -> 1.10.0: replace the jar the image copies",
          "PyYAML 5.3.1 -> 5.4: upgrade it in the image's pip install step (or its requirements file)",
          "stdlib 1.21.0 -> 1.26.10: rebuild the binary with Go 1.26.10 or later (the standard library is compiled in)",
          "smallvec 1.6.0 -> 1.6.1: rebuild the binary with the crate upgraded (cargo update -p, then cargo auditable build)"]),
        (("deps", "--rootfs", "alpine-3.18.0", "--vulns", "--plan"),
         ["openssl 3.1.0-r4 -> 3.1.8-r0: upgrade it in the image (apt-get / apk / dnf upgrade, or a newer base image)"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out and line in readme, (args, line, out[-1500:])
    called = [line for line in frame(work, env, "deps", "--rootfs", "app-image", "--vulns").splitlines()
              if "svc-go]" in line and ", called)" in line]
    assert len(called) == 4 and not any("GO-2025-3750" in line for line in called), called   # = govulncheck's set
    gate = subprocess.run([sys.executable, "-m", "frame.cli", "deps", "--rootfs", "debian-12.0", "--vulns",
                           "--fail-on", "critical"], cwd=work, env=env, capture_output=True, text=True)
    assert gate.returncode == 1
    import json
    sbom = json.loads(frame(work, env, "deps", "--rootfs", "alpine-3.18.0", "--sbom", "cyclonedx"))
    assert any(c["purl"] == "pkg:apk/alpine/openssl@3.1.0-r4?distro=3.18" for c in sbom["components"])


def test_upgrade_nuget_go_walkthrough(tmp_path):
    work = tmp_path / "upgrade-nuget-go"
    shutil.copytree(EXAMPLES / "upgrade-nuget-go", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"),
           "FRAME_REGISTRY_CACHE": str(work / "offline-registry"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "2 files" in frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories")
    readme = (work / "README.md").read_text()
    shown = [
        (("deps", "dotnet", "--vulns", "--plan"),
         ["4 known vulnerabilities:",
          "Azure.Identity 1.10.3 -> 1.11.4: raise the project's requirement  [packages.lock.json; fixes 2]",
          "Microsoft.Identity.Client 4.56.0 -> 4.60.4: override: a direct PackageReference at that version"]),
        (("deps", "dotnet", "--vulns", "--plan", "--registry"),
         ["Upgrade plan (3 packages):",
          "Microsoft.Identity.Client 4.56.0 -> 4.61.3: re-lock to it (admitted by the solved upgrades)",
          '+    <PackageReference Include="Azure.Identity" Version="1.11.4" />']),
        (("deps", "go", "--vulns", "--plan", "--registry"),
         ["github.com/gin-gonic/gin 1.7.0 -> 1.9.1: raise the project's requirement  [go.mod; fixes 3]",
          "fixes 26; 1 with no fix stay open: GO-2026-5932]",
          "needs Go 1.26.0 (go.mod says go 1.21); the newest fix that Go builds is 0.31.0 (go 1.20), fixing 6 of 26"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out and line in readme, (args, line, out[-1500:])
    solved = frame(work, env, "deps", "dotnet", "--vulns", "--plan", "--registry").split("Edits")[0]
    assert "override" not in solved


def test_vendored_c_walkthrough(tmp_path):
    work = tmp_path / "vendored-c"
    shutil.copytree(EXAMPLES / "vendored-c", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "1 C/C++ repository shard(s)" in frame(work, env, "kb", "pull", "--advisories", "--source",
                                                   "offline-advisories", "--project", ".")
    readme = (work / "README.md").read_text()
    shown = [
        (("deps", "."), ["third_party/cjson/cJSON.h  (GIT vendored): 1 packages, 1 direct",
                         "third_party/zlib/zlib.h  (GIT vendored): 1 packages, 1 direct",
                         "vendor/zlib-src  (GIT vendored): 1 packages, 1 direct"]),
        (("deps", ".", "--vulns"), ["19 known vulnerabilities:",
                                    "CRITICAL github.com/madler/zlib@1.2.11 (direct) CVE-2022-37434"]),
        (("deps", ".", "--vulns", "--plan"),
         ["github.com/madler/zlib@1.2.11: fixed upstream by commit (OSV names no release); update to a release after "
          "the fix (CVE-2018-25032, CVE-2022-37434, CVE-2023-45853, CVE-2026-22184, CVE-2026-3381, CVE-2026-76844)  "
          "[vendor/zlib-src]", "Upgrade plan (3 packages):"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out and line in readme, (args, line, out[-1500:])
    assert "include/zlib.h" not in frame(work, env, "deps", ".")            # a lone header is not vendored zlib
    lone = tmp_path / "lone" / "z"                                          # inflate.c alone fits three releases
    lone.mkdir(parents=True)
    shutil.copy(work / "vendor" / "zlib-src" / "inflate.c", lone)
    out = frame(work, env, "deps", str(tmp_path / "lone"), "--vulns")
    for line in ["warning: github.com/madler/zlib 1.2.9 or 1.2.10 or 1.2.11 (z): 1 advisory(ies) not decided, they "
                 "affect some of the 3 releases these files are in: CVE-2026-76844", "5 known vulnerabilities:",
                 "NOT DECIDED: 1 advisory(ies) (see the warnings above)"]:
        assert line in out and line in readme, (line, out)


def test_java_allocation_walkthrough(tmp_path):
    work = tmp_path / "java-allocation"
    shutil.copytree(EXAMPLES / "java-allocation", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    shown = [
        (("scan", "before", "--root", "."),
         ["Location: before/src/main/java/org/apache/kafka/common/record/internal/DefaultRecord.java:17:19",
          "Function: DefaultRecord.readFrom",
          "Location: before/src/main/java/org/apache/kafka/common/serialization/ListDeserializer.java:14:54",
          "Location: before/src/main/java/org/apache/kafka/streams/processor/internals/assignment/AssignmentInfo.java:15:43",
          "Scanned 3 files: 3 findings (3 medium)"]),
        (("scan", "before", "--root", ".", "--no-packs"), ["Scanned 3 files: 2 findings (2 medium)"]),
        (("scan", "after", "--root", "."), ["Scanned 3 files: 0 findings (none)"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out and line in readme, (args, line, out[-1500:])


def test_c_memory_pack_walkthrough(tmp_path):
    work = tmp_path / "c-memory-pack"
    shutil.copytree(EXAMPLES / "c-memory-pack", work)
    bare = tmp_path / "bare"
    shutil.copytree(work / "src", bare / "src")                  # the same source with no pack beside it
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    for cwd, args, lines in [
        (work, ("packs", "check", ".frame/packs/pool.toml"),
         ["ok   .frame/packs/pool.toml: c/pool (0 entry points, 0 rules, 4 function facts)"]),
        (work, ("scan", "src", "--root", "."),
         ["Location: src/session.c:12:4", "Description: Use after free: 'name' was freed. SL check: emp ⊬ name |-> _",
          "Scanned 2 files: 1 finding (1 critical)"]),
        (bare, ("scan", "src", "--root", "."),
         ["Location: src/session.c:23:4", "Use of uninitialized variable 'port'",
          "Scanned 2 files: 1 finding (1 medium)"]),
    ]:
        out = frame(cwd, env, *args)
        for line in lines:
            assert line in out and line in readme, (args, line, out[-1500:])


def test_npm_backport_walkthrough(tmp_path):
    work = tmp_path / "npm-backport"
    shutil.copytree(EXAMPLES / "npm-backport", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT),
           "FRAME_BACKPORT_CACHE": "offline-cache"}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories", "--project", ".")
    readme = (work / "README.md").read_text()
    out = frame(work, env, "deps", "--vulns", "--backport")
    for line in ["CRITICAL minimist@1.2.5 (direct, imported) GHSA-xvch-5gv4-984h",
                 "minimist@1.2.5: minimistjs/minimist@c2b981977fa8 applies (GHSA-xvch-5gv4-984h); not applied: "
                 "minimistjs/minimist@34e20b846111: does not apply to 1.2.5 (error: patch failed: index.js:7)",
                 "+-            if (key === '__proto__') return;", "++            if (isConstructorOrProto(o, key)) return;",
                 "+    \"postinstall\": \"patch-package\",",
                 "manual: install patch-package once: npm install --save-dev patch-package"]:
        assert line in out and line in readme, (line, out[-2000:])
    assert not (work / "patches").exists()
    frame(work, env, "deps", "--vulns", "--backport", "--apply")
    assert (work / "patches" / "minimist+1.2.5.patch").is_file()
    assert '"postinstall": "patch-package"' in (work / "package.json").read_text()


def test_go_govulncheck_walkthrough(tmp_path):
    """govulncheck needs Go; the report the README shows is the recorded one
    (tests/fixtures/sca/govulncheck), put where the README's command writes it."""
    import gzip
    work = tmp_path / "upgrade-nuget-go"
    shutil.copytree(EXAMPLES / "upgrade-nuget-go", work)
    (work / "go" / "govulncheck.json").write_bytes(
        gzip.decompress((ROOT / "tests" / "fixtures" / "sca" / "govulncheck" / "shop.json.gz").read_bytes()))
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories", "--ecosystems", "Go")
    out = frame(work, env, "deps", "go", "--vulns", "--govulncheck", "go/govulncheck.json")
    readme = (work / "README.md").read_text()
    for line in ["32 known vulnerabilities:",
                 "github.com/gin-gonic/gin@1.7.0 (direct, called) GHSA-h395-qcrw-5vmq",
                 "calls github.com/gin-gonic/gin.(*Engine).Run at main.go:8",
                 "govulncheck also reports 66 advisory(ies) in the Go standard library of go1.22.12 (33 called)"]:
        assert line in out and line in readme, (line, out[-1500:])


def test_iac_multicloud_walkthrough(tmp_path):
    work = tmp_path / "iac-multicloud"
    shutil.copytree(EXAMPLES / "iac-multicloud", work)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    out = frame(work, env, "iac", ".")
    lines = [l for l in readme.split("```console")[1].split("```")[0].splitlines() if l.strip() and not l.startswith("$")]
    assert len(lines) == 7          # five findings, the summary, the undecided container
    for line in lines:
        assert line in out, (line, out)
    assert "jump" not in out and "staging" not in out and "reports_public" not in out


def test_iac_walkthrough(tmp_path):
    work = tmp_path / "iac"
    shutil.copytree(EXAMPLES / "iac", work)
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    shown = [
        (("iac", "."), [
            "images/log-agent/Dockerfile:11: [medium] docker-root-user (CWE-250) images/log-agent/Dockerfile stage 1: "
            "The image runs as root [user]",
            "images/web/Dockerfile:9: [medium] docker-add-unverified-download (CWE-494) images/web/Dockerfile stage 1: "
            "ADD downloads a remote file without a checksum [instructions[0].sources[0]]",
            "images/web/Dockerfile:8: [low] docker-user-not-set (CWE-250)",
            "k8s/log-agent.yaml:13: [high] k8s-host-namespaces (CWE-668) DaemonSet/ops/log-agent: Pod shares the host's "
            "network, PID or IPC namespace [spec.template.spec.hostNetwork]",
            "k8s/log-agent.yaml:15: [medium] acme-memory-limit (CWE-770) DaemonSet/ops/log-agent: Container has no memory "
            "limit [spec.template.spec.containers[0]]",
            "[spec.template.spec.containers[0].securityContext.capabilities] (also k8s-capabilities-baseline)",
            "k8s/web.yaml:15: [medium] k8s-run-as-non-root (CWE-250) Deployment/shop/web: Container may run as root "
            "[spec.template.spec.containers[0]]",
            "terraform/database.tf:7: [high] aws-rds-public (CWE-284) aws_db_instance.orders: Database instance has a "
            "public endpoint [publicly_accessible]",
            "terraform/network.tf:21: [high] aws-sg-admin-from-internet (CWE-284) aws_security_group.bastion: Security "
            "group lets the internet reach SSH or RDP [ingress[0].cidr_blocks[0]]",
            "terraform/storage.tf:2: [high] aws-s3-public (CWE-732) aws_s3_bucket.assets: S3 bucket is open to the public "
            "(an ACL or bucket policy that takes effect)",
            "terraform/storage.tf:37: [high] aws-iam-full-admin (CWE-269) aws_iam_role_policy.deploy: IAM policy allows "
            "every action on every resource [policy_admin]",
            "cloudformation/marketing-site.yaml:25: [high] aws-s3-public (CWE-732) AWS::S3::Bucket SiteBucket: S3 bucket "
            "is open to the public (an ACL or bucket policy that takes effect) "
            "[PublicAccessBlockConfiguration.RestrictPublicBuckets]",
            "cloudformation/marketing-site.yaml:47: [high] aws-sg-admin-from-internet (CWE-284) AWS::EC2::SecurityGroup "
            "CmsSecurityGroup: Security group lets the internet reach SSH or RDP [SecurityGroupIngress[0].CidrIp]",
            "Infrastructure: 25 resource(s) in cloudformation: 1 file(s), dockerfile: 3 file(s), kubernetes: 4 file(s), "
            "terraform: 3 file(s); 25 finding(s), 2 suppressed, 2 undecided (depend on values the files do not give)",
            "undecided: images/web/Dockerfile:8 docker-root-user images/web/Dockerfile stage 1 (depends on the user of nginx)",
            "undecided: terraform/network.tf:42 aws-sg-admin-from-internet aws_vpc_security_group_ingress_rule.partner_ssh "
            "(depends on var.partner_cidr)",
            "warning: chart: Helm chart with 1 template(s) not checked (render it with --render-helm)"]),
        (("iac", ".", "--min-severity", "high"), [
            "Infrastructure: 25 resource(s) in cloudformation: 1 file(s), dockerfile: 3 file(s), kubernetes: 4 file(s), "
            "terraform: 3 file(s); 9 finding(s), 2 suppressed, 2 undecided"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out, (args, line, out[-2000:])
            assert line in readme, f"README does not show {line!r}"
    out = frame(work, env, "iac", ".")
    assert "k8s/api.yaml" not in out and "images/api" not in out and "k8s-privileged" not in out
    assert "aws_security_group.web" not in out and "aws-ebs-unencrypted" not in out
    assert "aws_s3_bucket.exports" not in out and "DebugSecurityGroup" not in out


def test_configs_walkthrough(tmp_path):
    work = tmp_path / "configs"
    shutil.copytree(EXAMPLES / "configs", work)
    readme = (work / "README.md").read_text()
    env = {k: v for k, v in os.environ.items() if not k.startswith("FRAME_LLM_")}
    env.update({"FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)})

    def run(*args, extra=None):
        proc = subprocess.run([sys.executable, "-m", "frame.cli", *args], cwd=work,
                              env={**env, **(extra or {})}, capture_output=True, text=True, timeout=600)
        return proc.returncode, proc.stdout + proc.stderr

    shutil.copy(work / "minimal.toml", work / ".frame.toml")
    code, out = run("scan", "app.py")
    for line in ["1. [CRITICAL] 🔴 sql_injection", "   Location: app.py:12:4"]:
        assert line in out and line in readme, (line, out[-2000:])
    assert code == 1 and "The exit status is 1." in readme
    (work / "typo.toml").write_text("[hunt]\nconcurency = 8\n")
    code, out = run("scan", "app.py", "--config", "typo.toml")
    line = "Error: typo.toml: [hunt] has unknown key(s) ['concurency']"
    assert code == 2 and line in out and line in readme, out
    code, out = run("scan", "app.py", extra={"FRAME_LLM_MAX_TOKENS": "900"})
    line = ("Warning: FRAME_LLM_MAX_TOKENS is no longer read; set llm.max_tokens in .frame.toml "
            "(or [tool.frame]) instead")
    assert line in out and line in readme, out


def test_business_logic_bounds_walkthrough(tmp_path):
    work = tmp_path / "business-logic"
    shutil.copytree(EXAMPLES / "business-logic", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    shown = [
        (("add_item", "12", "order.quantity"), [
            '"verdict": "refuted",', '"equals": 0,', '"from": "request.form"',
            '"reason": "a feasible path reaches line 12 with order.quantity = 0 (no condition on it on that path)",',
            '"origin": "order.quantity <- qty <- $qty_1 <- int(request.form[\\"qty\\"])"']),
        (("set_item", "23", "order.quantity"), [
            '"verdict": "proved",',
            '"reason": "every feasible path to line 23 entails order.quantity >= 1 (from: (!qty < 1 & !qty > 100))",']),
        (("pay", "33", "amount"), [
            '"equals": "NaN",',
            '"reason": "a feasible path reaches line 33 with amount = NaN (it passes: !amount <= 0)",']),
    ]
    for (name, line, var), lines in shown:
        out = frame(work, env, "query", ".", "check", "--name", name, "--line", line, "--kind",
                    "lower_bound", "--var", var, "--bound", "1", "--root", ".")
        for want in lines:
            assert want in out, (name, want, out[-2000:])
            assert want in readme, f"README does not show {want!r}"
    out = frame(work, env, "scan", ".", "--pack", "invariants.toml", "--root", ".")
    for want in ["1. [MEDIUM] 🟡 business_logic_flaw", "   Location: shop.py:12:0", "   Function: add_item",
                 "   Description: invariant order-quantity-positive (Order.quantity >= 1 and Order.quantity "
                 "<= 100): an order holds 1 to 100 items. Broken in add_item: order.quantity = qty: a "
                 "feasible path reaches line 12 with order.quantity = 0 (no condition on it on that path)",
                 "   CWE: CWE-1284"]:
        assert want in out, (want, out[-2000:])
        assert want in readme, f"README does not show {want!r}"
    assert "set_item" not in out


def test_engine_query_walkthrough(tmp_path):
    work = tmp_path / "engine-query"
    shutil.copytree(EXAMPLES / "engine-query", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    readme = (work / "README.md").read_text()
    shown = [
        (("callers", "--name", "run_query"), [
            '"caller": "items",', '"caller": "order",', '"caller": "refund",',
            '"code": "return str(run_query(\\"SELECT * FROM items WHERE name = \'\\" + name + \\"\'\\"))"']),
        (("trace", "--name", "run_query"), ['"cwe": "CWE-89",', '"source": "request.args",',
                                            '"evidence": "solver-verified"']),
        (("siblings", "--name", "refund"), [
            '"noreturn_guard@21: !(current_user.is_admin) -> abort(403)"',
            '"guards_at_data_access": []']),
        (("check", "--name", "order", "--line", "23", "--kind", "guarded_by", "--pattern", "is_admin"), [
            '"verdict": "proved",',
            '"reason": "every feasible path to line 23 passes !(current_user.is_admin) -> abort(403)"']),
        (("check", "--name", "refund", "--line", "28", "--kind", "guarded_by", "--pattern", "is_admin"), [
            '"verdict": "refuted",',
            '"reason": "a feasible path reaches line 28 without a condition matching \'is_admin\'"']),
    ]
    for args, lines in shown:
        out = frame(work, env, "query", ".", *args, "--root", ".")
        for line in lines:
            assert line in out, (args, line, out[-2000:])
            assert line in readme, f"README does not show {line!r}"
    proc = subprocess.run([sys.executable, "-m", "frame.cli", "query", ".", "--serve", "--root", "."],
                          cwd=work, env=env, capture_output=True, text=True, timeout=600,
                          input='{"id": 1, "tool": "callers", "args": {"name": "run_query"}}\n')
    answer = json.loads(proc.stdout)
    assert answer["id"] == 1 and len(answer["result"]["callers"]) == 3


def test_container_runtimes_walkthrough(tmp_path):
    work = tmp_path / "container-runtimes"
    shutil.copytree(EXAMPLES / "container-runtimes", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "1 files" in frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories",
                              "--ecosystems", "OpenJDK")
    readme = (work / "README.md").read_text()
    shown = [
        (("deps", "--rootfs", "temurin-17-jre", "--rootfs", "temurin-8-jre", "--rootfs", "semeru-17-jre"), [
            "temurin-17-jre:/opt/java/openjdk  (OpenJDK image): 1 packages, direct unknown",
            "OpenJDK: 2 distinct packages (0 direct, 0 dev only)",
            "JDK 17.0.21.0.3: its JVM is Openj9 (IBM Corporation), not HotSpot"]),
        (("deps", "--rootfs", "temurin-17-jre", "--vulns"), [
            "10 known vulnerabilities:",
            "HIGH     openjdk@17.0.21 (runtime) CVE-2026-114938: OpenJDK hotspot/compiler vulnerability; "
            "no fixed version named; last affected 17.0.21.0.3  [temurin-17-jre:/opt/java/openjdk]"]),
        (("deps", "--rootfs", "temurin-8-jre", "--vulns"), [
            "5 known vulnerabilities:",
            "HIGH     openjdk@1.8.0_512 (runtime) CVE-2026-114939: OpenJDK security-libs/org.ietf.jgss vulnerability; "
            "no fixed version named; last affected 8u512"]),
        (("deps", "--rootfs", "temurin-17-jre", "--vulns", "--plan"), [
            "Upgrade plan (1 package):",
            "openjdk@17.0.21: OpenJDK names the last affected version, not the fix; upgrade the JDK to a later "
            "release of its line (CVE-2026-114820, CVE-2026-114938"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out, (args, line, out[-2000:])
            assert line in readme, f"README does not show {line!r}"
    assert "CVE-2026-114938" not in frame(work, env, "deps", "--rootfs", "temurin-8-jre", "--vulns")


def test_malicious_packages_walkthrough(tmp_path):
    work = tmp_path / "malicious-packages"
    shutil.copytree(EXAMPLES / "malicious-packages", work)
    env = {**os.environ, "FRAME_KB_CACHE": str(tmp_path / "kb"), "PYTHONPATH": str(ROOT)}
    env.pop("FRAME_ADVISORIES_SOURCE", None)
    assert "2 files" in frame(work, env, "kb", "pull", "--advisories", "--source", "offline-advisories",
                              "--ecosystems", "PyPI,crates.io")
    readme = (work / "README.md").read_text()
    shown = [
        (("deps", "project", "--vulns"), [
            "2 known vulnerabilities:",
            "CRITICAL agent-framework@1.26.1 (direct, malicious) MAL-2026-20101: Malicious code in agent-framework "
            "(PyPI); malicious release: pin a release the advisory does not list and rotate every credential the "
            "machine or CI runner that installed it could reach  [requirements.txt]",
            "UNKNOWN  adler@1.0.2 (direct, unmaintained) RUSTSEC-2025-0056: adler crate is unmaintained, use adler2 "
            "instead; unmaintained, no fix will come: replace it (see the advisory)  [Cargo.lock]"]),
        (("deps", "project", "--vulns", "--plan"), [
            "adler@1.0.2: unmaintained, no fix will come; replace it with a maintained package (RUSTSEC-2025-0056: "
            "see the advisory)  [Cargo.lock]",
            "agent-framework@1.26.1: malicious release: pin a release other than 1.26.1, 1.26.2, then rotate every "
            "credential the machine or CI runner that installed it could reach (its code ran at install or start-up) "
            "(MAL-2026-20101)  [requirements.txt]"]),
        (("deps", "project", "--rootfs", "app-image", "--vulns"), [
            "startup hook: agent_framework_init.pth runs 1 line at every Python start, imported or not "
            "(installed by agent-framework 1.26.1)",
            "startup hook: distutils-precedence.pth runs 1 line at every Python start, imported or not "
            "(installed by setuptools 80.9.0)",
            "startup hook: zz_unclaimed.pth runs 1 line at every Python start, imported or not "
            "(no installed package lists it)"]),
    ]
    for args, lines in shown:
        out = frame(work, env, *args)
        for line in lines:
            assert line in out, (args, line)
            assert line in readme, line

