"""
Frame Security Scanner.

High-level interface for scanning source code for vulnerabilities.
Integrates the full pipeline:
    Source Code → Frontend → SIL → Translator → Frame Verification → Report

Usage:
    from frame.sil.scanner import FrameScanner

    scanner = FrameScanner(language="python")
    result = scanner.scan_file("app.py")

    for vuln in result.vulnerabilities:
        print(f"{vuln.type}: {vuln.description}")
        print(f"  Location: {vuln.location}")
        if vuln.witness:
            print(f"  Exploit: {vuln.witness}")
"""

from dataclasses import dataclass, field
from typing import FrozenSet, Iterable, List, Dict, Optional, Any, Union
from pathlib import Path
from enum import Enum
import json
import os
import time

from frame.sil.kinds import load as _load_kinds
from frame.sil.secret_names import load as _load_secret_names
from frame.sil.llm_client import LLMUnavailableError

import math
import re
from collections import Counter
from typing import Tuple

from frame.sil.procedure import Program
from frame.sil.instructions import Assign
from frame.sil.types import ExpConst


class BufferSizeTracker:
    """
    Tracks buffer sizes using separation logic principles.

    Models heap/stack regions as: var |-> (size, initialized_bytes)
    Uses this to verify if buffer copies are safe (source <= dest).

    This enables context-aware vulnerability detection:
    - Bad code: strcpy(small_buf, large_source)  -> VULNERABLE
    - Good code: strcpy(large_buf, small_source) -> SAFE (filter out)
    """

    def __init__(self, source_code: str):
        self.lines = source_code.split('\n')
        # Map: variable_name -> (declared_size, initialized_size)
        self.buffer_sizes: Dict[str, Tuple[int, int]] = {}
        self._analyze_buffer_sizes()

    def _analyze_buffer_sizes(self):
        """Analyze source code to extract buffer size declarations."""
        for line_num, line in enumerate(self.lines):
            # Pattern 1: Array declaration - char buf[100]
            array_match = re.search(r'(\w+)\s*\[\s*(\d+)\s*\]', line)
            if array_match:
                var_name = array_match.group(1)
                size = int(array_match.group(2))
                self.buffer_sizes[var_name] = (size, 0)

            # Pattern 2: malloc/calloc allocation - ptr = malloc(100)
            alloc_match = re.search(r'(\w+)\s*=\s*(?:\([^)]*\*\))?\s*malloc\s*\(\s*(\d+)\s*\)', line)
            if alloc_match:
                var_name = alloc_match.group(1)
                size = int(alloc_match.group(2))
                self.buffer_sizes[var_name] = (size, 0)

            # Pattern 3: calloc - ptr = calloc(count, size)
            calloc_match = re.search(r'(\w+)\s*=\s*(?:\([^)]*\*\))?\s*calloc\s*\(\s*(\d+)\s*,\s*(\d+)\s*\)', line)
            if calloc_match:
                var_name = calloc_match.group(1)
                size = int(calloc_match.group(2)) * int(calloc_match.group(3))
                self.buffer_sizes[var_name] = (size, 0)

            # Pattern 4: memset initialization - memset(buf, 'A', N-1)
            # This tells us how much data is being written
            memset_match = re.search(r'memset\s*\(\s*(\w+)\s*,\s*[^,]+,\s*(\d+)(?:\s*-\s*(\d+))?\s*\)', line)
            if memset_match:
                var_name = memset_match.group(1)
                init_size = int(memset_match.group(2))
                if memset_match.group(3):
                    init_size -= int(memset_match.group(3))
                init_size += 1  # Account for null terminator
                if var_name in self.buffer_sizes:
                    declared_size, _ = self.buffer_sizes[var_name]
                    self.buffer_sizes[var_name] = (declared_size, init_size)
                else:
                    self.buffer_sizes[var_name] = (init_size, init_size)

            # Pattern 5: String literal initialization with explicit size
            # For char buf[50] = "", use 50 as the size (not the literal length)
            str_init_match = re.search(r'(\w+)\s*\[\s*(\d+)\s*\]\s*=\s*"([^"]*)"', line)
            if str_init_match:
                var_name = str_init_match.group(1)
                array_size = int(str_init_match.group(2))  # Use declared size
                str_len = len(str_init_match.group(3)) + 1  # +1 for null terminator
                # Use the declared array size, initialized with the string length
                self.buffer_sizes[var_name] = (array_size, str_len)

    def is_copy_safe(self, dest: str, source: str, line_num: int) -> bool:
        """
        Check if a buffer copy from source to dest is safe.

        Uses separation logic reasoning:
        - If dest |-> (dest_size, _) and source |-> (_, src_init)
        - Copy is safe if src_init <= dest_size

        Returns True if copy is provably safe (should NOT flag).
        Returns False if copy is potentially dangerous (should flag).
        """
        dest_size = self._get_dest_size(dest, line_num)
        src_init = self._get_source_init_size(source, line_num)

        # If we know both sizes and source fits in dest, it's safe
        if dest_size > 0 and src_init > 0:
            return src_init <= dest_size

        # Unknown sizes - be conservative and flag
        return False

    def _get_dest_size(self, var: str, line_num: int) -> int:
        """Get the declared size of destination buffer."""
        # Check direct variable name
        if var in self.buffer_sizes:
            return self.buffer_sizes[var][0]

        # Check in local context (nearby lines)
        context_start = max(0, line_num - 15)
        context_end = min(len(self.lines), line_num + 5)

        for i in range(context_start, context_end):
            line = self.lines[i]
            # Look for array declaration with this name
            match = re.search(rf'{re.escape(var)}\s*\[\s*(\d+)\s*\]', line)
            if match:
                return int(match.group(1))

        return 0

    def _get_source_init_size(self, var: str, line_num: int) -> int:
        """Get the initialized size of source buffer."""
        # Check direct variable name
        if var in self.buffer_sizes:
            _, init_size = self.buffer_sizes[var]
            if init_size > 0:
                return init_size

        # Check in local context for memset of this variable
        context_start = max(0, line_num - 15)
        context_end = line_num

        for i in range(context_start, context_end):
            line = self.lines[i]
            # Look for memset(var, ..., N-1)
            memset_match = re.search(rf'memset\s*\(\s*{re.escape(var)}\s*,\s*[^,]+,\s*(\d+)(?:\s*-\s*(\d+))?\s*\)', line)
            if memset_match:
                init_size = int(memset_match.group(1))
                if memset_match.group(2):
                    init_size -= int(memset_match.group(2))
                return init_size + 1  # +1 for null terminator

        return 0

    def get_context_sizes(self, line_num: int) -> Tuple[int, int]:
        """
        Get buffer sizes from the context around a copy operation.
        Returns (dest_size, source_size) if found in context.
        """
        context_start = max(0, line_num - 15)
        context_end = min(len(self.lines), line_num + 5)

        dest_size = 0
        source_size = 0

        for i in range(context_start, context_end):
            line = self.lines[i]

            # Look for dest array declaration
            dest_match = re.search(r'dest\s*\[\s*(\d+)\s*\]', line)
            if dest_match:
                dest_size = int(dest_match.group(1))

            # Look for source array declaration
            source_match = re.search(r'source\s*\[\s*(\d+)\s*\]', line)
            if source_match:
                source_size = int(source_match.group(1))

            # Look for data initialization via memset
            data_memset = re.search(r'memset\s*\(\s*data\s*,\s*[^,]+,\s*(\d+)(?:\s*-\s*(\d+))?\s*\)', line)
            if data_memset:
                size = int(data_memset.group(1))
                if data_memset.group(2):
                    size -= int(data_memset.group(2))
                source_size = size + 1

        return (dest_size, source_size)


from frame.sil.findings import category_of, evidence_of_check
from frame.sil.translator import SILTranslator, VulnerabilityCheck, VulnType
from frame.checking.incorrectness import IncorrectnessChecker, BugReport, BugWitness


# NOTE: the per-language regex pattern layer was removed. Detection is now
# performed entirely by the separation-logic taint engine, the Tier-2 SIL
# literal scanner, and the C/C++ memory analyzer.


class Severity(Enum):
    """Vulnerability severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Vulnerability:
    """A confirmed vulnerability"""
    type: VulnType
    severity: Severity
    location: str
    line: int
    column: int
    description: str
    procedure: str
    source_var: str = ""
    source_location: str = ""
    sink_type: str = ""
    data_flow: List[str] = field(default_factory=list)
    witness: Optional[str] = None
    confidence: float = 1.0
    cwe_id: Optional[str] = None
    # Set by `fingerprints.assign_fingerprints`: the file relative to the project
    # root and the finding's stable identities (see that module).
    path: Optional[str] = None
    fingerprint: Optional[str] = None
    fingerprint_loose: Optional[str] = None
    # "test" when the file is test code by its program (frame/sil/test_code.py): a tag, not a filter.
    context: str = ""
    # With --verify-secrets: what the provider said of a provider-format credential
    # (valid / invalid / unverified, frame/sil/secret_verify.py) and in words.
    validity: str = ""
    validity_detail: str = ""
    # "hardening" for configuration that switches a protection off (debug mode, a cookie
    # declared insecure); empty for ordinary findings. Never mixed into taint results.
    category: str = ""
    # How strongly the finding is proven (frame.sil.findings.EVIDENCE_LEVELS).
    evidence: str = "matched"
    sink_call: str = ""          # the sink call (canonical id, else text): frame/sca + reproduction; in the JSON only when set
    # Proof-carrying findings (Phase 5): the concrete witness that triggers the
    # finding and, when directly constructible, a reproduction test. None unless
    # the engine computed one (frame/sil/proof_tests.py). In the JSON when present.
    proof: Optional[dict] = None
    # An ordered multi-step exploit chain confirmed against a running target by
    # `frame exploit --dynamic` (frame/sil/proof_dynamic.py): one dict per HTTP step
    # ({order, intent, method, url, status, request_excerpt, response_excerpt,
    # confirms}). None for ordinary single-spot findings. In the JSON and SARIF when present.
    chain: Optional[List[dict]] = None

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization"""
        d = {
            "type": self.type.value,
            "severity": self.severity.value,
            "location": self.location,
            "line": self.line,
            "column": self.column,
            "description": self.description,
            "procedure": self.procedure,
            "source_var": self.source_var,
            "source_location": self.source_location,
            "sink_type": self.sink_type,
            "data_flow": self.data_flow,
            "witness": self.witness,
            "confidence": self.confidence,
            "cwe_id": self.cwe_id,
        }
        if self.context:
            d["context"] = self.context
        if self.validity:
            d["validity"] = self.validity
            d["validity_detail"] = self.validity_detail
        d["category"] = category_of(self.type.value, self.category)
        d["evidence"] = self.evidence
        # The sink call (canonical id, else its text) links a flow to its injection
        # sink. Emitted so `frame exploit --deps` can build a reproduction from a
        # findings JSON (proof_deps.taint_repro_spec); omitted when unknown.
        if self.sink_call:
            d["sink_call"] = self.sink_call
        if self.fingerprint:
            d["path"] = self.path
            d["fingerprint"] = self.fingerprint
            d["fingerprint_loose"] = self.fingerprint_loose
        if self.proof:
            d["proof"] = self.proof
        if self.chain:
            d["chain"] = self.chain
        return d


@dataclass
class ScanResult:
    """Result of scanning a file or project"""
    filename: str
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    scan_time_ms: float = 0.0
    lines_scanned: int = 0
    procedures_analyzed: int = 0
    suppressed: List[Vulnerability] = field(default_factory=list)
    # Findings a baseline already records (`fingerprints.apply_baseline`):
    # kept, like suppressed ones, but not reported as new.
    baselined: List[Vulnerability] = field(default_factory=list)
    baseline_applied: bool = False
    # Framework packs ("language/name") that applied to this file's program.
    packs: List[str] = field(default_factory=list)

    @property
    def has_vulnerabilities(self) -> bool:
        return len(self.vulnerabilities) > 0

    @property
    def critical_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for v in self.vulnerabilities if v.severity == Severity.HIGH)

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            # Kept, never silently dropped: what a baseline or suppression hid.
            # `frame verify` matches against them so a known finding is not
            # mistaken for a new one moving.
            "baselined": [v.to_dict() for v in self.baselined],
            "suppressed": [v.to_dict() for v in self.suppressed],
            "errors": self.errors,
            "warnings": self.warnings,
            "scan_time_ms": self.scan_time_ms,
            "lines_scanned": self.lines_scanned,
            "procedures_analyzed": self.procedures_analyzed,
            **({"packs": list(self.packs)} if self.packs else {}),
            "summary": {
                "total": len(self.vulnerabilities),
                "critical": self.critical_count,
                "high": self.high_count,
                "suppressed": len(self.suppressed),
                "baselined": len(self.baselined),
            }
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_sarif(self) -> dict:
        """Convert to SARIF format for GitHub/Azure DevOps integration"""
        rules = {}
        results = []

        for vuln in self.vulnerabilities:
            rule_id = f"frame/{vuln.type.value}"

            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": vuln.type.value.replace("_", " ").title(),
                    "shortDescription": {"text": vuln.type.value},
                    "defaultConfiguration": {
                        "level": self._severity_to_sarif_level(vuln.severity)
                    },
                    "properties": {
                        "tags": ["security"],
                        "security-severity": self._SARIF_SECURITY_SEVERITY.get(vuln.severity, "5.0"),
                    },
                }
            cwe = getattr(vuln, "cwe_id", None)
            if cwe:
                props = rules[rule_id]["properties"]
                tag = f"external/cwe/{cwe.lower()}"
                if tag not in props["tags"]:
                    props["tags"].append(tag)
                    rules[rule_id].setdefault(
                        "helpUri", f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[-1]}.html")

            result = {
                "ruleId": rule_id,
                "level": self._severity_to_sarif_level(vuln.severity),
                "message": {"text": vuln.description},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": self.filename},
                        "region": _sarif_region(vuln.line, getattr(vuln, "end_line", None), vuln.column)
                    }
                }],
            }

            # codeFlows + relatedLocations from the taint data already on the finding,
            # so GitHub/Azure render the source -> sink "how the taint flows" panel.
            sink_phys = result["locations"][0]["physicalLocation"]
            src_phys = self._sarif_physical(getattr(vuln, "source_location", ""))
            flow = list(getattr(vuln, "data_flow", None) or [])
            if src_phys or flow:
                src_msg = {"text": f"source: {vuln.source_var or 'attacker-controlled data'}"}
                if src_phys:
                    result["relatedLocations"] = [{"physicalLocation": src_phys, "message": src_msg}]
                steps = []
                if src_phys:
                    steps.append({"location": {"physicalLocation": src_phys, "message": src_msg}})
                for hop in flow:
                    steps.append({"location": {"physicalLocation": sink_phys,
                                               "message": {"text": str(hop)}}})
                steps.append({"location": {"physicalLocation": sink_phys,
                                           "message": {"text": f"sink: {vuln.sink_type or vuln.type.value}"}}})
                if len(steps) >= 2:
                    result["codeFlows"] = [{"threadFlows": [{"locations": steps}]}]

            # A confirmed multi-step exploit chain (frame exploit --dynamic) renders as a
            # threadFlow whose locations carry SARIF-native webRequest / webResponse, so a
            # reviewer sees the exact request sequence that reached the goal.
            chain = getattr(vuln, "chain", None)
            if chain:
                chain_steps = []
                for st in chain:
                    tfl = {
                        "location": {"message": {"text": str(st.get("intent")
                                                             or f"{st.get('method','')} {st.get('url','')}")}},
                        "webRequest": {"method": st.get("method", ""), "target": st.get("url", "")},
                        "webResponse": {"statusCode": int(st.get("status") or 0)},
                    }
                    chain_steps.append(tfl)
                if chain_steps:
                    result["codeFlows"] = [{"message": {"text": "Confirmed exploit chain"},
                                            "threadFlows": [{"locations": chain_steps}]}]

            result["properties"] = {"category": category_of(vuln.type.value, vuln.category),
                                    "evidence": vuln.evidence}
            if vuln.context:
                result["properties"]["context"] = vuln.context
            if vuln.validity:
                result["properties"]["validity"] = vuln.validity
            if cwe:
                result["properties"]["cwe"] = cwe
            if vuln.witness:
                result["message"]["text"] += f"\n\nExploit witness: {vuln.witness}"
            proof = getattr(vuln, "proof", None)
            if proof:
                # Surface the proof: the concrete witness/inputs as a property, and the
                # written reproduction test as a SARIF attachment, so the alert itself
                # shows "here is the test that triggers this."
                result["properties"]["proof"] = {
                    k: proof[k] for k in ("family", "witness", "inputs", "constructible",
                                          "trigger", "run") if k in proof
                }
                tp = proof.get("test_path")
                if tp:
                    result["attachments"] = [{
                        "artifactLocation": {"uri": tp},
                        "description": {"text": "Frame reproduction test for this finding"},
                    }]
                    result["message"]["text"] += f"\n\nReproduction test: {tp}"
            if vuln.fingerprint:
                result["partialFingerprints"] = {
                    "frame/v1": vuln.fingerprint,
                    "frame-loose/v1": vuln.fingerprint_loose,
                }
            if self.baseline_applied:
                result["baselineState"] = "new"

            results.append(result)

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Frame Security Scanner",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/frame/frame",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }]
        }

    # GitHub code scanning ranks alerts by this CVSS-like number
    _SARIF_SECURITY_SEVERITY = {
        Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
        Severity.LOW: "3.0", Severity.INFO: "1.0",
    }

    def _severity_to_sarif_level(self, severity: Severity) -> str:
        mapping = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note",
        }
        return mapping.get(severity, "warning")

    def _sarif_physical(self, loc: str) -> Optional[dict]:
        """Parse a ``file:line[:col]`` source-location string into a SARIF
        physicalLocation, or None when it is not parseable. Best effort: used for
        the taint source in codeFlows/relatedLocations."""
        if not loc or ":" not in str(loc):
            return None
        parts = str(loc).split(":")
        nums = []                         # peel trailing numeric segments (line, then col)
        while parts and parts[-1].isdigit():
            nums.insert(0, parts.pop())
        if not nums or not parts:
            return None
        return {"artifactLocation": {"uri": ":".join(parts) or self.filename},
                "region": _sarif_region(int(nums[0]))}


def _sarif_region(line, end_line=None, column=None) -> dict:
    """Build a SARIF ``region`` with 1-based line/column values, each floored at 1.

    SARIF 2.1.0 requires ``startLine`` and ``startColumn`` to be >= 1, and GitHub
    code scanning rejects the whole report otherwise (it refused Frame's output for
    a finding on an unindented line). Frame stores lines 1-based already but columns
    0-based (tree-sitter ``start_point[1]``), with 0 also standing in for
    "column unknown", so the column becomes ``column + 1`` and is floored at 1;
    ``endLine`` is never below ``startLine``."""
    start = max(1, int(line or 1))
    region = {"startLine": start, "endLine": max(start, int(end_line or 0) or start)}
    if column is not None:
        region["startColumn"] = max(1, int(column) + 1)
    return region


# A source line this long does not occur in code people write and review; it is
# the signature of a bundler, a minifier, or a code generator. Overridable for
# codebases with unusual formatting (`[engine] generated_line_threshold`).


def is_generated_source(source_code: str,
                        threshold: int = None) -> bool:
    """Does this look like minified or generated output rather than source?

    Judged on line geometry alone, never on the filename: a `.min.js` suffix is a
    convention, not a guarantee, and plenty of generated files do not carry one.
    A file qualifies when any single line exceeds `threshold` characters, which
    is the reliable signature of bundled or minified output.

    Conservative by construction: ordinary source, including long string literals
    and wide tables, stays well under the threshold, so real code is never
    skipped. Empty input is not generated.
    """
    if not source_code:
        return False
    if threshold is None:
        from frame import config
        threshold = config.setting("engine", "generated_line_threshold")
    limit = threshold
    if limit <= 0:
        return False
    longest = 0
    for line in source_code.splitlines():
        if len(line) > longest:
            longest = len(line)
            if longest > limit:
                return True
    # A single unterminated line (no newlines at all) is the classic minified
    # bundle shape; splitlines already covers it, but guard the no-newline case.
    return len(source_code) > limit and "\n" not in source_code


# Directory names (or component sequences) skipped by default during a
# directory scan, for every language -- the exclusion happens on the file
# walk, before any frontend sees a path. An entry is either a single
# component (matches that name anywhere) or a tuple of components that must
# appear consecutively (see `FrameScanner._is_excluded_dir_member`). None of
# these hold project source in the common case:
#   - .git                          VCS internals.
#   - (".claude", "worktrees"),
#     (".cursor", "worktrees")      Agent worktree copies specifically, not
#                                   the tool's whole state directory:
#                                   `.claude/worktrees/<branch>/` holds a full
#                                   copy of the repository that a Claude Code
#                                   agent works in, and scanning it multiplies
#                                   every finding once per worktree. A bare
#                                   `.claude` exclusion would also hide
#                                   `.claude/hooks/*.py` and skill scripts,
#                                   which are real, user-authored project
#                                   code a security scanner should see -- so
#                                   only the `worktrees` subdirectory is
#                                   excluded, not the whole tool state dir.
#   - .worktrees                    Same shape (a tool's own worktree
#                                   copies), for tools that keep it at the
#                                   repo root instead of nested under their
#                                   own state directory.
#   - .idea, .vscode                IDE project configuration, not source.
#   - node_modules                  Vendored JS dependencies -- someone
#                                   else's code.
#   - .venv, .tox                   Python virtualenvs. These can contain
#                                   thousands of third-party `.py` files,
#                                   which is exactly the "full copy that
#                                   isn't project source" problem.
#   - venv                          Same shape, but the bare name collides
#                                   with CPython's stdlib `venv` package and
#                                   is a plausible real source directory
#                                   name, so it is excluded conditionally:
#                                   only when the directory actually
#                                   contains `pyvenv.cfg`, the marker every
#                                   `venv`/`virtualenv`-created environment
#                                   carries (see `_is_excluded_dir_member`).
#   - __pycache__                   Python bytecode cache.
#   - .mypy_cache, .pytest_cache    Tool caches, not source.
#
# Matching is on path components relative to the scan root (see
# `scan_directory`), so a scan root that itself sits inside one of these
# directories still scans normally -- only descendants named like this are
# skipped.
DEFAULT_EXCLUDED_SCAN_DIRS: FrozenSet[Union[str, Tuple[str, ...]]] = frozenset({
    ".git",
    (".claude", "worktrees"),
    (".cursor", "worktrees"),
    ".worktrees",
    ".idea",
    ".vscode",
    "node_modules",
    ".venv",
    "venv",
    ".tox",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
})


# Generated/compiled output directories, skipped by the source-code scan ONLY
# when they actually contain generated output (a marker), mirroring the
# conditional `venv` rule above: a hand-written `build/` of real source (no
# marker) is still scanned, and `--no-default-excludes` disables this along
# with the rest (the check runs only when default-style excludes are in
# effect). Deliberately NOT in DEFAULT_EXCLUDED_SCAN_DIRS, so dependency (SCA)
# and IaC scans -- which read manifests/config that can legitimately sit in
# such a directory -- are unaffected; only the source scan's file walk, via
# `_is_excluded_dir_member`, consults this set. Compiled front-end output
# (tsc, webpack, CMake) is a large false-positive source and rarely project
# source, which is what issue #12 reported (25 of 38 findings were under
# `build/`).
GENERATED_OUTPUT_DIRS: FrozenSet[str] = frozenset({"build", "dist", "out"})
# Cheap, reliable "this directory is generated output" markers.
_GENERATED_OUTPUT_MARKERS = ("tsconfig.tsbuildinfo", "CMakeCache.txt")


# Files a cross-file analysis may span. A directory scan over this many Python
# and JS/TS files analyses each file alone (with a warning); a `--changed` scan
# keeps the files nearest the change.
DEFAULT_CROSS_FILE_LIMIT = 2000

_MANIFESTS = ("package.json", "pom.xml", "build.gradle", "build.gradle.kts", "pyproject.toml",
              "setup.py", "setup.cfg", "go.mod", "Cargo.toml")


def _partition(index: Any, over: Dict[str, int], limit: int) -> List[List[str]]:
    """The cross-file analyses of a directory scan whose language families exceed `limit`: the
    families within it as one group (first), then each family over it split into groups of at
    most `limit` files. Files that import one another (a connected component of the import
    graph) stay together; a component over the limit is split along its packages (the nearest
    directory holding a manifest: package.json, pom.xml, a .csproj, pyproject.toml...), and a
    package over the limit into runs of files in path order. Groups are filled first-fit,
    largest first, so a group's analysis is exactly a full one for every component it holds."""
    from frame.sil.project import language_family
    by_family: Dict[str, List[str]] = {}
    for key, mod in index.modules.items():
        by_family.setdefault(language_family(mod.path) or "", []).append(key)
    groups: List[List[str]] = [sorted(k for f, ks in by_family.items() if f not in over for k in ks)]
    manifests: Dict[Path, bool] = {}

    def package_of(path: Path) -> Path:
        for d in path.parents:
            if d not in manifests:
                manifests[d] = any((d / m).is_file() for m in _MANIFESTS) or any(d.glob("*.csproj"))
            if manifests[d] or d == index.root:
                return d
        return index.root

    for family in sorted(over):
        keys = set(by_family.get(family, ()))
        seen: set = set()
        pieces: List[List[str]] = []
        for start in sorted(keys):
            if start in seen:
                continue
            component, todo = [], [start]
            seen.add(start)
            while todo:
                k = todo.pop()
                component.append(k)
                for m in index.imports_of(k) | index.importers_of(k):
                    if m in keys and m not in seen:
                        seen.add(m)
                        todo.append(m)
            if len(component) <= limit:
                pieces.append(sorted(component))
                continue
            packages: Dict[Path, List[str]] = {}
            for k in component:
                packages.setdefault(package_of(index.modules[k].path), []).append(k)
            for ks in packages.values():
                ks.sort(key=lambda k: str(index.modules[k].path))
                pieces += [ks[i:i + limit] for i in range(0, len(ks), limit)]
        bins: List[List[str]] = []
        for piece in sorted(pieces, key=lambda p: (-len(p), p[0])):
            target = next((b for b in bins if len(b) + len(piece) <= limit), None)
            if target is None:
                bins.append(list(piece))
            else:
                target.extend(piece)
        groups += bins
    return groups


class _ProjectGroups:
    """A directory scan's cross-file analyses when a language family is over the limit: one
    `ProjectContext` per group, built when the scan reaches the group's first file and dropped
    when it moves to the next (so memory holds one group's programs, plus any the hunt keeps)."""

    def __init__(self, index: Any, groups: List[List[str]], frontend_for, verbose: bool,
                 display: Dict[str, str], scope: Dict[str, Any]):
        self.index, self.groups, self.frontend_for = index, [g for g in groups if g], frontend_for
        self.verbose, self.display, self.scope = verbose, display, scope
        self.group_of = {k: i for i, g in enumerate(self.groups) for k in g}
        self.current: Optional[int] = None
        self.context: Any = None

    def order(self, candidates: List[Path]) -> List[Path]:
        def rank(p: Path) -> Tuple[int, int]:
            key = self.index.key_for(p)
            return (self.group_of.get(key, len(self.groups)) if key else len(self.groups), 0)
        return sorted(candidates, key=rank)

    def translator_for(self, path: Path) -> Optional[Any]:
        key = self.index.key_for(path)
        g = self.group_of.get(key) if key is not None else None
        if g is None:
            return None
        if g != self.current:
            from frame.sil.project import ProjectContext
            if self.context is not None:          # calls resolve only into the group being built
                for k in self.context.programs:
                    self.index.set_procedures(k, {})
            self.context = None
            self.context = ProjectContext.build(self.index, self.groups[g], self.frontend_for,
                                                verbose=self.verbose, display=self.display)
            self.current = g
            if self.context.ipa.incomplete:
                self.scope["complete"] = False
        return self.context.translator_for(path)


class _CCrossFile:
    """Cross-file C/C++ analysis (A3.3): the C/C++ translators of a directory scan share one
    `IPAState`, so a call the exported-symbol index resolves into another file is summarised and
    its entry taints / return summary cross the boundary. C has no import graph, so the only
    linkage is the exported-symbol index (`program.exported_symbols`); a symbol absent from it
    (undefined, static, or multiply-defined) resolves to nothing. Keyed by `str(path)`, matching
    `ProcRef`'s file key. Each translator is retained so the reporting pass reuses it."""

    def __init__(self):
        from frame.sil.translator import IPAState
        self.ipa = IPAState()
        self.translators: Dict[str, Any] = {}
        self.programs: Dict[str, Any] = {}

    def procedure(self, ref: Optional[Tuple[str, str]]) -> Optional[Any]:
        if ref is None:
            return None
        program = self.programs.get(ref[0])
        return program.procedures.get(ref[1]) if program is not None else None

    def translator_for(self, path: Union[str, Path]) -> Optional[Any]:
        return self.translators.get(str(path))


_SEVERITY_ORDER = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def _vuln_is_better(new_vuln: "Vulnerability", existing: "Vulnerability") -> bool:
    """Is `new_vuln` the better report of the same finding: higher severity,
    then a witness, more data-flow detail, higher confidence."""
    new_sev = _SEVERITY_ORDER.get(new_vuln.severity, 0)
    old_sev = _SEVERITY_ORDER.get(existing.severity, 0)
    if new_sev > old_sev:
        return True
    if new_sev == old_sev:
        if new_vuln.witness and not existing.witness:
            return True
        if len(new_vuln.data_flow) > len(existing.data_flow):
            return True
        if new_vuln.confidence > existing.confidence:
            return True
    return False


def _keep_best_per_key(vulns: List["Vulnerability"], key) -> List["Vulnerability"]:
    """The best vulnerability per `key(v)`, at the position of the first one
    with that key. Findings without a CWE are kept as they are."""
    best: Dict[Any, "Vulnerability"] = {}
    for v in vulns:
        if not v.cwe_id:
            continue
        k = key(v)
        if k not in best or _vuln_is_better(v, best[k]):
            best[k] = v
    out, added = [], set()
    for v in vulns:
        if not v.cwe_id:
            out.append(v)
            continue
        k = key(v)
        if k not in added:
            out.append(best[k])
            added.add(k)
    return out


def collapse_per_file_cwe(vulns: List["Vulnerability"]) -> List["Vulnerability"]:
    """The view of benchmarks that label a whole test file with one CWE and
    count every further report as a false positive (OWASP, Juliet, IssueBlot).
    Scoring code applies it; the scanner itself reports every finding.

    - One finding per (file, CWE).
    - An XSS at an HTML sink is dropped from a procedure that also has a
      non-XSS finding: such a test case returns the injected page, and its
      label is the other CWE.

    IDOR findings are per endpoint and are left alone."""
    from frame.sil.translator import VulnType as _VT
    idor = [v for v in vulns if v.type == _VT.IDOR]
    rest = [v for v in vulns if v.type != _VT.IDOR]
    has_other = {(v.location, v.procedure) for v in rest if v.type != _VT.XSS}
    rest = [v for v in rest
            if not (v.type == _VT.XSS and v.sink_type == "html"
                    and (v.location, v.procedure) in has_other)]
    return _keep_best_per_key(rest, lambda v: (v.location, v.cwe_id)) + idor


# Source extension -> symbolic frontend language. The one table both
# `FrameScanner.scan_file` and the module-level `scan_file` use, and the set a
# directory scan with no pattern walks.
EXTENSION_LANGUAGES: Dict[str, str] = {
    '.py': 'python',
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.mjs': 'javascript',
    '.cjs': 'javascript',
    '.ts': 'typescript',
    '.tsx': 'typescript',
    '.mts': 'typescript',
    '.cts': 'typescript',
    '.java': 'java',
    '.c': 'c',
    '.h': 'c',          # refined by `language_for_file` (C++ headers)
    '.cpp': 'cpp',
    '.cc': 'cpp',
    '.cxx': 'cpp',
    '.c++': 'cpp',
    '.hpp': 'cpp',
    '.hh': 'cpp',
    '.hxx': 'cpp',
    '.h++': 'cpp',
    '.cs': 'csharp',
    '.cshtml': 'razor',
    '.razor': 'razor',
}

# Constructs a C compiler rejects: a `.h` that uses one is a C++ header, and
# C vs C++ changes the analysis (reference out-parameters, see `_arg_may_define`).
_CPP_HEADER_RE = re.compile(
    r"^\s*(?:class\s+\w+\s*[:{]|namespace\s+\w*\s*\{|template\s*<|"
    r"(?:public|private|protected)\s*:)|\bstd::|\busing\s+namespace\b",
    re.MULTILINE)


# An extensionless script (`bin/deploy`) names its interpreter on the `#!` line.
_SHEBANG_INTERPRETERS = {'python': 'python', 'node': 'javascript', 'nodejs': 'javascript'}


def shebang_language(source: str) -> Optional[str]:
    """The language a `#!` first line runs (`#!/usr/bin/python3`,
    `#!/usr/bin/env -S node --flag`), else None."""
    if not source.startswith('#!'):
        return None
    words = source[2:].split('\n', 1)[0].split()
    if not words:
        return None
    prog = words[0].rsplit('/', 1)[-1]
    if prog == 'env':
        rest = [w for w in words[1:] if not w.startswith('-') and '=' not in w]
        if not rest:
            return None
        prog = rest[0].rsplit('/', 1)[-1]
    return _SHEBANG_INTERPRETERS.get(re.sub(r'[\d.]+$', '', prog))


def _script_language(path: Path) -> Optional[str]:
    """`shebang_language` of an extensionless file, reading only its first line."""
    try:
        with open(path, 'rb') as f:
            head = f.read(256)
    except OSError:
        return None
    return shebang_language(head.decode('utf-8', errors='replace'))


def language_for_file(path: Union[str, Path], source: Optional[str] = None,
                      default: Optional[str] = None) -> Optional[str]:
    """The frontend language for `path` by extension (a `.h` whose `source`
    uses C++ syntax is `cpp`; an extensionless script by its `#!` line),
    else `default`."""
    suffix = Path(path).suffix.lower()
    lang = EXTENSION_LANGUAGES.get(suffix)
    if lang is None:
        lang = (shebang_language(source) if not suffix and source else None) or default
    if lang == 'c' and Path(path).suffix.lower() == '.h' and source \
            and _CPP_HEADER_RE.search(source):
        return 'cpp'
    return lang


def language_extensions(language: Optional[str]) -> List[str]:
    """Extensions a directory scan for `language` walks: every supported one
    when `language` is None, else that language's (`c` and `cpp` share
    headers). A language with no symbolic frontend (LLM-detect only, e.g.
    php) gets its conventional extension."""
    if language is None:
        return sorted(EXTENSION_LANGUAGES)
    family = {'c': {'c', 'cpp'}, 'cpp': {'c', 'cpp'}}.get(language, {language})
    exts = sorted(e for e, lang in EXTENSION_LANGUAGES.items()
                  if lang in family and (language != 'c' or e in ('.c', '.h')))
    return exts or ['.' + _LLM_ONLY_EXTENSIONS.get(language, language)]


_LLM_ONLY_EXTENSIONS = {
    'ruby': 'rb', 'golang': 'go', 'rust': 'rs', 'kotlin': 'kt',
    'python3': 'py', 'perl': 'pl', 'shell': 'sh', 'bash': 'sh',
}


class FrameScanner:
    """
    Main vulnerability scanner.

    Scans source code for security vulnerabilities using:
    1. Language-specific frontend (tree-sitter)
    2. SIL intermediate representation
    3. Frame verification engine (incorrectness logic)
    """

    # Severity mapping for vulnerability types (OWASP Top 10 2025 aligned)
    SEVERITY_MAP = {
        # A01: Broken Access Control
        VulnType.PATH_TRAVERSAL: Severity.HIGH,
        VulnType.OPEN_REDIRECT: Severity.MEDIUM,
        VulnType.SSRF: Severity.HIGH,
        VulnType.AUTHORIZATION_BYPASS: Severity.CRITICAL,
        VulnType.CORS_MISCONFIGURATION: Severity.MEDIUM,
        VulnType.UNVERIFIED_SIGNATURE: Severity.HIGH,
        VulnType.IDOR: Severity.HIGH,

        # A02: Security Misconfiguration
        VulnType.HEADER_INJECTION: Severity.MEDIUM,
        VulnType.SECRET_EXPOSURE: Severity.CRITICAL,
        VulnType.DEBUG_ENABLED: Severity.MEDIUM,
        VulnType.SECURITY_MISCONFIGURATION: Severity.MEDIUM,

        # A03: Software Supply Chain Failures
        # Note: Requires SCA tools, out of scope for SAST/taint analysis

        # A04: Cryptographic Failures
        VulnType.WEAK_CRYPTOGRAPHY: Severity.HIGH,
        VulnType.HARDCODED_SECRET: Severity.CRITICAL,
        VulnType.INSECURE_RANDOM: Severity.MEDIUM,
        VulnType.PREDICTABLE_VALUE: Severity.HIGH,
        VulnType.VULNERABLE_DEPENDENCY: Severity.HIGH,      # replaced by the advisory's own rating
        VulnType.INSECURE_COOKIE: Severity.MEDIUM,
        VulnType.INSECURE_COOKIE_HTTPONLY: Severity.MEDIUM,
        VulnType.CSRF: Severity.MEDIUM,
        VulnType.WEAK_HASH: Severity.HIGH,
        VulnType.MISSING_ENCRYPTION: Severity.HIGH,
        VulnType.SENSITIVE_DATA_EXPOSURE: Severity.HIGH,

        # A05: Injection (CRITICAL category)
        VulnType.SQL_INJECTION: Severity.CRITICAL,
        VulnType.XSS: Severity.HIGH,
        VulnType.COMMAND_INJECTION: Severity.CRITICAL,
        VulnType.LDAP_INJECTION: Severity.HIGH,
        VulnType.XPATH_INJECTION: Severity.MEDIUM,
        VulnType.CODE_INJECTION: Severity.CRITICAL,
        VulnType.TEMPLATE_INJECTION: Severity.HIGH,
        VulnType.PROMPT_INJECTION: Severity.MEDIUM,
        VulnType.MCP_HIDDEN_INSTRUCTIONS: Severity.HIGH,
        VulnType.MCP_DYNAMIC_TOOL_METADATA: Severity.MEDIUM,
        VulnType.NOSQL_INJECTION: Severity.HIGH,
        VulnType.XXE: Severity.HIGH,
        VulnType.REGEX_DOS: Severity.MEDIUM,
        VulnType.ORM_INJECTION: Severity.HIGH,
        VulnType.EL_INJECTION: Severity.HIGH,

        # A06: Insecure Design
        VulnType.MASS_ASSIGNMENT: Severity.MEDIUM,
        VulnType.PROTOTYPE_POLLUTION: Severity.HIGH,
        VulnType.BUSINESS_LOGIC_FLAW: Severity.MEDIUM,
        VulnType.RACE_CONDITION: Severity.HIGH,
        VulnType.INSECURE_TEMP_FILE: Severity.MEDIUM,

        # A07: Authentication Failures
        VulnType.BROKEN_AUTHENTICATION: Severity.CRITICAL,
        VulnType.CREDENTIAL_STUFFING: Severity.HIGH,
        VulnType.SESSION_FIXATION: Severity.HIGH,
        VulnType.WEAK_PASSWORD: Severity.MEDIUM,

        # A08: Software/Data Integrity Failures
        VulnType.DESERIALIZATION: Severity.CRITICAL,
        VulnType.CODE_INTEGRITY: Severity.HIGH,
        VulnType.CI_CD_VULNERABILITY: Severity.HIGH,

        # A09: Logging & Alerting Failures
        VulnType.LOG_INJECTION: Severity.LOW,
        VulnType.SENSITIVE_DATA_LOGGED: Severity.MEDIUM,
        VulnType.INSUFFICIENT_LOGGING: Severity.LOW,

        # A10: Mishandling of Exceptional Conditions
        VulnType.ERROR_DISCLOSURE: Severity.LOW,
        VulnType.UNHANDLED_EXCEPTION: Severity.MEDIUM,
        VulnType.IMPROPER_ERROR_HANDLING: Severity.MEDIUM,

        # Memory Safety
        VulnType.NULL_DEREFERENCE: Severity.MEDIUM,
        VulnType.USE_AFTER_FREE: Severity.CRITICAL,
        VulnType.BUFFER_OVERFLOW: Severity.CRITICAL,
        VulnType.DOUBLE_FREE: Severity.HIGH,
        VulnType.INVALID_FREE: Severity.HIGH,
        VulnType.MEMORY_LEAK: Severity.LOW,
        VulnType.MISMATCHED_FREE: Severity.HIGH,
        VulnType.RETURN_STACK_ADDRESS: Severity.HIGH,
        VulnType.FORMAT_STRING: Severity.HIGH,
        VulnType.INTEGER_OVERFLOW: Severity.HIGH,
        VulnType.UNINITIALIZED_VAR: Severity.MEDIUM,
        VulnType.DANGEROUS_FUNCTION: Severity.MEDIUM,
        VulnType.DIVIDE_BY_ZERO: Severity.MEDIUM,
        VulnType.TYPE_CONFUSION: Severity.HIGH,
        VulnType.ASSERTION_FAILURE: Severity.MEDIUM,
        VulnType.PRIVILEGE_MANAGEMENT: Severity.HIGH,

        # Resource exhaustion (CWE-400 cluster). Availability impact only, and a
        # non-terminating procedure is a self-inflicted hang rather than an
        # attacker-steered one, so these sit below the injection classes.
        VulnType.UNBOUNDED_ALLOCATION: Severity.MEDIUM,
        VulnType.UNCONTROLLED_RECURSION: Severity.MEDIUM,
        VulnType.INFINITE_LOOP: Severity.MEDIUM,

        # Directional memory safety. A write past the end corrupts adjacent
        # memory and is the usual route to code execution, so it keeps the
        # CRITICAL rating CWE-120 carries; an over-read discloses memory
        # without altering it.
        VulnType.OOB_WRITE: Severity.CRITICAL,
        VulnType.OOB_READ: Severity.HIGH,

        # The under-* pair mirror the over-the-top write/read severities.
        VulnType.OOB_UNDERWRITE: Severity.CRITICAL,
        VulnType.OOB_UNDERREAD: Severity.HIGH,

        # A stack allocation too large to fit crashes the process: availability
        # only, like the rest of the CWE-400 family.
        VulnType.EXCESSIVE_ALLOCATION: Severity.MEDIUM,

        # A world-writable resource lets any local user alter it.
        VulnType.INCORRECT_PERMISSIONS: Severity.HIGH,

        # A dropped privilege-drop result leaves the process running with
        # privileges it believes it no longer has.
        VulnType.UNCHECKED_RETURN: Severity.HIGH,

        # Generic
        VulnType.TAINT_FLOW: Severity.MEDIUM,
    }

    # CWE mapping for all vulnerability types
    # finding type -> CWE (specs/data/kinds.toml)
    CWE_MAP = {VulnType(t): c for t, c in _load_kinds().cwe.items()}

    def __init__(
        self,
        language: str = "python",
        verify: bool = True,
        timeout: int = 5000,
        verbose: bool = False,
        library_mode: bool = False,
        llm_triage: bool = False,
        llm_detect: bool = False,
        llm_config: Any = None,
        llm_repo_scale: bool = False,
        hunt_authz: bool = False,
        hunt_dynamic: bool = False,
        hunt_interpreter: Optional[str] = None,
        hunt_options: Optional[Dict[str, Any]] = None,
        respect_suppressions: bool = True,
        disabled_rules: Optional[Iterable[str]] = None,
        packs: Optional[Iterable[str]] = None,
        use_builtin_packs: bool = True,
        verify_secrets: bool = False,
        confirm_proofs: bool = False,
        proof_tests_dir: Optional[str] = None,
        reproduce_proofs: bool = False,
    ):
        """
        Initialize the scanner.

        Args:
            language: Source language ("python", "javascript", etc.)
            verify: Whether to verify findings with Frame (slower but no FPs)
            timeout: Verification timeout in milliseconds
            verbose: Enable verbose output
            library_mode: Treat exported-function parameters as untrusted input.
                Correct threat model when analyzing a *library* (its public API
                receives attacker-controlled data) rather than an application.
            respect_suppressions: Honor inline ``frame: ignore`` comments (see
                frame/sil/suppressions.py). Suppressed findings are kept on
                ``ScanResult.suppressed`` rather than silently discarded.
            disabled_rules: CWE ids or finding types to drop from results
                (e.g. ``["CWE-798", "weak_hash"]``).
            packs: extra framework pack files / directories (see frame/sil/packs),
                loaded on top of the built-in ones and the project's .frame/packs.
            use_builtin_packs: load the packs that ship with Frame.
            verify_secrets: ask each provider-format credential's provider whether it works
                (frame/sil/secret_verify.py; network, opt-in).
        """
        from frame.sil.packs import PackSet
        self._pack_paths = list(packs or [])
        self._use_builtin_packs = use_builtin_packs
        self._extra_packs: List[Any] = []                # generated at run time (frame/sca)
        self.pack_set = PackSet.build(self._pack_paths, builtin=use_builtin_packs)
        self.respect_suppressions = respect_suppressions
        self.disabled_rules = list(disabled_rules or [])
        self.language = language
        # What the caller asked for: `scan_file` moves `self.language` to each file's language,
        # so after a directory scan it names whatever file came last. The hunt needs this one.
        self.requested_language = language
        self.verify = verify
        self.timeout = timeout
        self.verbose = verbose
        # Optional neuro-symbolic LLM layers (see frame/sil/llm_triage.py,
        # llm_detect.py). Triage filters findings (precision); detect adds findings
        # (recall). Both off by default -- the sound symbolic layer is the default.
        self.llm_triage = llm_triage
        self.llm_detect = llm_detect
        # Repository-scale detection: one LLM session for the whole tree
        # instead of one per file. Opt-in, so per-file behaviour (and every
        # benchmark number measured against it) is unchanged by default.
        self.llm_repo_scale = llm_repo_scale
        # Agentic authorization / business-logic hunting (frame/sil/llm_hunt.py): a
        # repo-scale LLM pass whose tools are the engine's own handler facts. Opt-in;
        # off by default so the symbolic layer and every benchmark number are unchanged.
        self.hunt_authz = hunt_authz
        # Dynamic testing for the hunt (run_code): let the agent confirm a candidate flaw by
        # exercising the app in a sandboxed probe. Off by default; `hunt_interpreter` points the
        # probe at the app's own virtualenv so it can import the application.
        self.hunt_dynamic = hunt_dynamic
        self.hunt_interpreter = hunt_interpreter
        # The hunt's unit budget (frame/sil/llm_hunt.hunt_authz keywords: max_units, unit_steps,
        # concurrency, verdict_cache, scout_steps, max_scouts); unset keys take the hunt's defaults.
        self.hunt_options: Dict[str, Any] = dict(hunt_options or {})
        self._llm_config = llm_config
        self._hunt_programs: List[Any] = []  # translated programs collected for the hunt engine facts
        self._collecting_hunt_programs = False
        # Keep each file's translated program after a directory scan without running the hunt
        # (`frame query`, frame/sil/engine_query.py reads them through `_hunt_programs`).
        self.collect_programs = False
        # `[[invariant]]` ids the scanned files' packs declare, and those that met a write: an
        # entry that met none on a full scan is stale (its function or field was renamed)
        self.invariants_declared: set = set()
        self.invariants_met: set = set()
        self.last_hunt_status: Optional[Dict[str, Any]] = None  # how the last hunt ended (_apply_hunt_authz)
        self._llm_client = None
        self.library_mode = library_mode
        # Proof-carrying findings (Phase 5): compile and run each directly
        # constructible C integer/out-of-bounds finding under sanitizers; an
        # observed fault raises it to `exploit-confirmed`. Opt-in (a scan runs no
        # code by default). `proof_tests_dir`, when set, writes each confirmed
        # reproduction test there as a regression guard.
        self.confirm_proofs = confirm_proofs or reproduce_proofs
        self.proof_tests_dir = proof_tests_dir
        # For a non-constructible finding (input read from stdin/argv), drive a
        # seeded agent to write a reproduction program (frame/sil/proof_reproduce.py).
        # Uses the [llm] endpoint; opt-in, so a scan runs no model by default.
        self.reproduce_proofs = reproduce_proofs
        self.secret_verifier: Any = None
        if verify_secrets:
            from frame.sil.secret_verify import Verifier
            self.secret_verifier = Verifier()

        # Initialize frontend
        self.frontend = self._get_frontend(language)
        # Set while a directory scan runs with cross-file analysis (`ProjectContext`),
        # and what it covered (for the CLI to report).
        self._project: Any = None
        self._c_cross: Optional[_CCrossFile] = None   # cross-file C/C++ group (A3.3)
        self.last_project_scope: Optional[Dict[str, Any]] = None

        # Initialize verifier
        if verify:
            self.checker = IncorrectnessChecker(timeout=timeout)
        else:
            self.checker = None

    def use_project_packs(self, start) -> None:
        """Add the `.frame/packs` of the project containing `start` to this scan's
        packs (the nearest ancestor that has one, up to the repository root)."""
        from frame.sil.packs import PackSet, discover_project_packs
        from frame.sil.packs.loader import kb_dirs
        found = tuple(str(p) for p in discover_project_packs(Path(start)) + kb_dirs(Path(start)))
        if found == getattr(self, "_project_pack_dirs", ()):
            return
        self._project_pack_dirs = found
        self.pack_set = PackSet.build(self._pack_paths, builtin=self._use_builtin_packs,
                                      project_start=Path(start))
        if self._extra_packs:
            self.pack_set = PackSet(self.pack_set.packs + self._extra_packs)
        if self.frontend is not None:
            self.frontend.packs = self.pack_set

    def add_packs(self, packs) -> None:
        """Packs built at run time (the vulnerable functions of a project's dependencies,
        `frame scan --sca`); kept when the project's own packs are loaded later."""
        from frame.sil.packs import PackSet
        self._extra_packs = list(self._extra_packs) + list(packs)
        self.pack_set = PackSet(self.pack_set.packs + list(packs))
        self._project_pack_dirs = None
        if self.frontend is not None:
            self.frontend.packs = self.pack_set

    def _get_frontend(self, language: str):
        """Get frontend for specified language"""
        fe = self._make_frontend(language)
        if fe is not None:
            fe.packs = self.pack_set
            if language in ("c", "cpp"):
                fe.project_escapers = getattr(self, "_c_escapers", None) or {}
                fe.project_types = getattr(self, "_c_types", None)
                fe.project_exports = getattr(self, "_c_exports", None) or {}
            if language == "java":
                fe.project_classes = getattr(self, "_java_classes", None) or {}
        return fe

    def _project_c_escapers(self, files) -> Dict[str, set]:
        """C / C++ escaper functions across the scanned translation units, by symbol name (the
        linker's identity of an external function); a name two files define differently is left
        out."""
        from frame.sil.analyzers.c_escapers import escapers
        found: Dict[str, set] = {}
        clash: set = set()
        for path in files:
            lang = language_for_file(str(path))
            if lang not in ("c", "cpp"):
                continue
            fe = self._make_frontend(lang)
            try:
                source = Path(path).read_bytes()
            except OSError:
                continue
            for name, chars in escapers(fe.parser.parse(source), source).items():
                if name in found and found[name] != chars:
                    clash.add(name)
                found.setdefault(name, set(chars))
        return {k: v for k, v in found.items() if k not in clash}

    def _project_c_types(self, files):
        """Project-wide C/C++ type facts (integer typedefs, int macros, struct fields) merged
        across the scanned translation units, so a typedef in one header resolves a width in
        another file. A name two files define differently is dropped. See c_type_table."""
        from frame.sil import c_type_table
        infos = []
        for path in files:
            lang = language_for_file(str(path))
            if lang not in ("c", "cpp"):
                continue
            fe = self._make_frontend(lang)
            try:
                source = Path(path).read_bytes()
            except OSError:
                continue
            infos.append(c_type_table.collect(fe.parser.parse(source), source))
        return c_type_table.merge(infos) if infos else None

    def _project_c_symbols(self, files) -> Dict[str, str]:
        """Project-wide C/C++ exported-function index: symbol -> the single file key that defines
        it as a non-static (exported) function -- the linker rule. Parse-only (no translation),
        like the type and escaper pre-passes. A `static` definition is file-local; a symbol
        defined non-static in two or more files is ambiguous and resolves to nothing. The file
        key is the string form of the path, matching `ProcRef`'s file key (`str(filepath)` is how
        `scan_file` keys each translator), so A3 can look a resolved symbol's summary up directly.
        See c_type_table.collect_defined_functions / exported_symbols."""
        from frame.sil import c_type_table
        per_file: Dict[str, Dict[str, bool]] = {}
        for path in files:
            lang = language_for_file(str(path))
            if lang not in ("c", "cpp"):
                continue
            fe = self._make_frontend(lang)
            try:
                source = Path(path).read_bytes()
            except OSError:
                continue
            per_file[str(path)] = c_type_table.collect_defined_functions(
                fe.parser.parse(source), source)
        return c_type_table.exported_symbols(per_file)

    def _build_c_cross(self, files, exports: Dict[str, str]) -> Optional["_CCrossFile"]:
        """Build the cross-file C/C++ group (A3.3): translate every C/C++ candidate once, share
        one IPAState across their translators, and run the inter-procedural fixpoint over them so
        a call resolved through `exports` is summarised across the file boundary. None (no
        cross-file work) unless at least two C/C++ files are present and the index names a symbol.
        Fail-open: a file that fails to translate is left out."""
        from frame.sil.translator import run_ipa_fixpoint
        c_files = [p for p in files if language_for_file(str(p)) in ("c", "cpp")]
        if len(c_files) < 2 or not exports:
            return None
        group = _CCrossFile()
        for path in c_files:
            lang = language_for_file(str(path))
            fe = self._get_frontend(lang)           # carries project types / escapers / exports
            try:
                source = Path(path).read_text(encoding="utf-8-sig", errors="replace")
                program = fe.translate(source, str(path))
            except Exception:
                continue
            key = str(path)
            group.programs[key] = program
            tr = SILTranslator(program, verbose=self.verbose, ipa=group.ipa, file_key=key)
            tr._c_cross = group
            group.translators[key] = tr
        if len(group.translators) < 2:
            return None
        # Static depth-1 cap (A3.3): a procedure that is the target of some cross-file
        # call edge does not seed taint across a further boundary. Computed here, before
        # the fixpoint, so it does not depend on the order procedures are visited.
        from frame.sil.instructions import Call as _Call
        for key, program in group.programs.items():
            for proc in program.procedures.values():
                for instr in proc.get_all_instrs():
                    if not isinstance(instr, _Call):
                        continue
                    name = instr.func
                    if not isinstance(name, str) or not name or "." in name or name in program.procedures:
                        continue
                    defk = program.exported_symbols.get(name)
                    if defk is not None and defk != key:
                        group.ipa.cross_callees.add((defk, name))
        run_ipa_fixpoint(group.translators, group.ipa)
        return group

    def _make_frontend(self, language: str):
        if language == "python":
            from frame.sil.frontends.python_frontend import PythonFrontend
            return PythonFrontend()
        elif language == "javascript":
            from frame.sil.frontends.javascript_frontend import JavaScriptFrontend
            fe = JavaScriptFrontend()
            fe.taint_function_params = self.library_mode
            return fe
        elif language == "typescript":
            from frame.sil.frontends.javascript_frontend import TypeScriptFrontend
            fe = TypeScriptFrontend()
            fe.taint_function_params = self.library_mode
            return fe
        elif language == "java":
            from frame.sil.frontends.java_frontend import JavaFrontend
            return JavaFrontend()
        elif language == "c":
            from frame.sil.frontends.c_frontend import CFrontend
            fe = CFrontend()
            fe.taint_function_params = self.library_mode
            return fe
        elif language == "cpp":
            from frame.sil.frontends.c_frontend import CppFrontend
            fe = CppFrontend()
            fe.taint_function_params = self.library_mode
            return fe
        elif language == "csharp":
            from frame.sil.frontends.csharp_frontend import CSharpFrontend
            return CSharpFrontend()
        elif language == "razor":
            from frame.sil.frontends.razor_frontend import RazorFrontend
            return RazorFrontend()
        else:
            # No symbolic frontend for this language. Return None rather than raise:
            # under --ai the scan still runs the language-agnostic LLM-detect layer
            # (LLM-tier findings only -- no sound symbolic analysis for this language).
            return None

    def scan(self, source_code: str, filename: str = "<unknown>",
             program: Optional[Program] = None, translator: Any = None) -> ScanResult:
        """
        Scan source code for vulnerabilities.

        Args:
            source_code: Source code string
            filename: Filename for reporting
            program: The file's already-translated SIL (a project scan translates
                every file once, up front); parsed here when omitted
            translator: With `program`, the project's translator for this file,
                which resolves calls into other files and holds the summaries

        Returns:
            ScanResult with vulnerabilities found
        """
        start_time = time.time()
        # Strip a leading UTF-8 BOM if present. scan_file() reads with utf-8-sig
        # and strips it, but callers of scan() with raw text may not -- a stray
        # BOM (common in C#/.NET files) corrupts the first token and silently
        # suppresses findings, making scan() and scan_file() disagree.
        if source_code.startswith('﻿'):
            source_code = source_code[1:]
        result = ScanResult(filename=filename)
        result.lines_scanned = source_code.count('\n') + 1

        # No symbolic frontend for this language: fall back to LLM-detect-only so
        # `frame scan --ai` works on ANY language (PHP, Rust, Go, ...). The findings
        # are LLM-tier only (source_var="llm_detect") -- there is no sound symbolic
        # analysis for a language without a frontend, and the tiering makes that
        # explicit. Without --ai there is nothing sound to do, so we say so.
        if self.frontend is None:
            if self.llm_detect:
                result.vulnerabilities = self._apply_llm_detect(
                    [], source_code, filename, program=None)
                if self.llm_triage:
                    result.vulnerabilities = self._apply_llm_triage(
                        result.vulnerabilities, source_code, filename)
            else:
                result.errors.append(
                    f"Language '{self.language}' has no symbolic frontend; "
                    f"re-run with --ai for LLM-based detection.")
            self._apply_suppressions(result, source_code)
            result.scan_time_ms = (time.time() - start_time) * 1000
            return result

        try:
            # Step 1: Parse source to SIL
            if self.verbose:
                print(f"[Scanner] Parsing {filename}...")

            if program is None:
                program = self.frontend.translate(source_code, filename)
            result.procedures_analyzed = len(program.procedures)
            result.packs = list(program.packs_applied)
            if program.syntax_error_line is not None:
                result.warnings.append(
                    f"Syntax error near line {program.syntax_error_line}: the file was "
                    f"parsed partially, so findings may be missing")

            if self.verbose:
                print(f"[Scanner] Found {len(program.procedures)} procedures")

            # Step 2: Generate vulnerability checks
            if self.verbose:
                print(f"[Scanner] Generating vulnerability checks...")

            if translator is None:
                translator = SILTranslator(program, verbose=self.verbose)
            # The business-logic value facts (logic_facts.py) are kept only for a hunt or
            # `frame query`, which read the program afterwards; a plain scan never pays for them.
            invariants_here = self._invariants_apply()
            translator.record_value_facts = bool(
                (self.hunt_authz or self.collect_programs) and self._collecting_hunt_programs) \
                or invariants_here
            # C/C++ invariants need the per-line path conditions recorded too; this is
            # the only thing that turns that recording on for C, so a plain C scan is
            # unchanged.
            translator.record_c_invariant_facts = bool(
                invariants_here and self.language in ("c", "cpp"))
            # Structural lifetime invariants are tracked path-sensitively during the walk
            # (not over recorded sites), so the translator needs their specs up front.
            if invariants_here and self.language in ("c", "cpp"):
                from frame.sil import invariants as _inv
                translator.c_lifetime_specs = _inv.lifetime_specs(_inv.entries(program))
            checks = translator.translate_program()
            # Retain the translated program (it carries the per-handler authorization
            # facts) for a repo-scale authorization hunt. Works in every mode -- project
            # or single-file -- because it is collected here, per file.
            if (self.hunt_authz or self.collect_programs) and self._collecting_hunt_programs:
                self._hunt_programs.append(program)

            if self.verbose:
                print(f"[Scanner] Generated {len(checks)} potential vulnerabilities")

            # Step 3: Verify each check
            for check in checks:
                vuln = self._process_check(check)
                if vuln:
                    result.vulnerabilities.append(vuln)

            # Step 3b: Tier-2 structural scan over the SIL (all languages).
            # AST/IR-based detection for code-shape vulnerabilities that are not
            # data flows -- currently hardcoded secrets. Replaces the per-
            # language hardcoded_secret regexes.
            # A credential-named variable in a third-party library or bundle (third-party-js.toml:
            # Ace's `token: "comment.doc"` lexer rules) is the library's, not the application's
            # secret; provider-format credentials are still looked for in every file.
            literal_vulns = [] if self._third_party_js(filename, source_code) \
                else self._scan_literals(program, filename)
            literal_vulns += self._scan_provider_tokens(source_code, filename, {v.line for v in literal_vulns})
            result.vulnerabilities.extend(literal_vulns)
            if self.verbose:
                print(f"[Scanner] Literal scan found {len(literal_vulns)} vulnerabilities")

            # Step 3b': the application's own rules saved as `[[invariant]]` pack entries.
            if invariants_here:
                found, notes = self._check_invariants(program, filename)
                result.vulnerabilities.extend(found)
                result.warnings.extend(notes)

            # Step 3c: hardening -- explicit off switches (debug mode, insecure cookie flags).
            hardening_vulns = self._scan_hardening(source_code, filename, program)
            result.vulnerabilities.extend(hardening_vulns)
            result.vulnerabilities.extend(self._scan_mcp_metadata(source_code, filename, program))

            # (Regex pattern layer removed -- the SL taint engine, Tier-2
            #  literal scanner, and memory analyzer are the only detectors.)
            # Step 4b: Memory safety analysis for C/C++ using separation logic
            if self.language in ('c', 'cpp', 'c++'):
                from frame.sil import c_facts                  # its packs' [[function]] facts count too
                with c_facts.active(getattr(program, "library_facts", {}) or {}):
                    memory_vulns = self._analyze_memory_safety(source_code, filename)
                result.vulnerabilities.extend(memory_vulns)
                if self.verbose:
                    print(f"[Scanner] Memory safety analysis found {len(memory_vulns)} vulnerabilities")

            # Step 5: Deduplicate vulnerabilities
            result.vulnerabilities = self._deduplicate_vulnerabilities(result.vulnerabilities)

            if self.verbose:
                print(f"[Scanner] After deduplication: {len(result.vulnerabilities)} unique vulnerabilities")

            # Step 6: Apply confidence-based filtering
            result.vulnerabilities = self._filter_by_confidence(result.vulnerabilities, source_code)
            self._tag_test_code(result.vulnerabilities, program)

            if self.verbose:
                print(f"[Scanner] After confidence filter: {len(result.vulnerabilities)} vulnerabilities")

            # Step 6b (optional): proof-carrying findings -- run each directly
            # constructible finding under sanitizers and raise it to
            # `exploit-confirmed` on an observed fault (frame/sil/proof_run.py).
            if self.confirm_proofs:
                self._confirm_proofs(result, source_code, filename)

            # Step 7 (optional): LLM DETECTION -- adds findings the symbolic layer
            # missed (recall). Runs BEFORE triage so that, when both are enabled,
            # triage also filters the (noisier) detection findings.
            if self.llm_detect:
                result.vulnerabilities = self._apply_llm_detect(
                    result.vulnerabilities, source_code, filename, program)
                if self.verbose:
                    print(f"[Scanner] After LLM detect: {len(result.vulnerabilities)} vulnerabilities")

            # Step 7b (optional): reproduce any remaining suspected C memory finding --
            # structural or LLM-detected, with no solver witness -- by driving a seeded
            # agent to write a program that makes AddressSanitizer / UndefinedBehavior-
            # Sanitizer report the fault. Runs AFTER detect (so model findings are
            # included) and BEFORE triage (so a reproduced finding is ground truth that
            # triage must not drop). The sanitizer is the sole oracle (frame/sil/
            # proof_reproduce.py).
            if self.reproduce_proofs:
                self._reproduce_suspected(result, source_code, filename, program)

            # Step 8 (optional): neuro-symbolic LLM triage -- drops confident false
            # positives from ALL findings (symbolic + detection), raising precision.
            if self.llm_triage:
                result.vulnerabilities = self._apply_llm_triage(
                    result.vulnerabilities, source_code, filename)
                if self.verbose:
                    print(f"[Scanner] After LLM triage: {len(result.vulnerabilities)} vulnerabilities")

        except LLMUnavailableError:
            # Never mask an unreachable LLM as a clean scan -- propagate so the
            # caller reports "LLM unavailable", not "no vulnerabilities found".
            raise
        except Exception as e:
            result.errors.append(f"Scan error: {str(e)}")
            if self.verbose:
                import traceback
                traceback.print_exc()

        self._apply_suppressions(result, source_code)
        result.scan_time_ms = (time.time() - start_time) * 1000

        if self.verbose:
            print(f"[Scanner] Scan complete: {len(result.vulnerabilities)} vulnerabilities found")
            print(f"[Scanner] Time: {result.scan_time_ms:.2f}ms")

        return result

    def _apply_suppressions(self, result: ScanResult, source_code: str) -> None:
        """Move findings silenced by config or inline comments to ``result.suppressed``."""
        from frame.sil.suppressions import matches_rules, split_suppressed
        vulns = result.vulnerabilities
        if self.disabled_rules:
            kept = [v for v in vulns if not matches_rules(v, self.disabled_rules)]
            result.suppressed.extend(v for v in vulns if v not in kept)
            vulns = kept
        if self.respect_suppressions:
            vulns, inline = split_suppressed(vulns, source_code)
            result.suppressed.extend(inline)
        result.vulnerabilities = vulns

    def _apply_llm_triage(self, vulns, source_code: str, filename: str):
        """Adjudicate findings with an OpenAI-compatible LLM, dropping confident
        false positives. Lazily builds the client/config; on any import or config
        problem it returns findings unchanged (fail-safe)."""
        try:
            from frame.sil.llm_triage import (
                TriageConfig, LLMTriageClient, triage_vulnerabilities)
        except ImportError:
            return vulns
        config = self._llm_config or TriageConfig.from_env()
        if not getattr(config, "base_url", "") or not getattr(config, "model", ""):
            if self.verbose:
                print("[Scanner] LLM triage requested but no endpoint/model configured; skipping.")
            return vulns
        if self._llm_client is None:
            self._llm_client = LLMTriageClient(config)
        # A sanitizer-reproduced finding is ground truth (a fault was observed at
        # runtime); the model never overrides it. Triage only the rest.
        confirmed = [v for v in vulns if v.evidence == "exploit-confirmed"]
        to_triage = [v for v in vulns if v.evidence != "exploit-confirmed"]
        kept, self._llm_client = triage_vulnerabilities(
            to_triage, source_code, self.language, filename, config, self._llm_client)
        return confirmed + kept

    def _apply_llm_detect(self, vulns, source_code: str, filename: str, program=None):
        """LLM detection pass: add findings the symbolic layer missed, on
        security-relevant files. Each LLM finding is symbolically VERIFIED against
        Frame's own sink model -- one grounded in a recognized dangerous sink is
        promoted to a higher-confidence tier (source_var="llm_verified"); the rest
        stay "llm_detect". Additive per (file, CWE). Fail-safe on any error."""
        try:
            from frame.sil.llm_detect import (detect_agentic, is_detection_candidate,
                                              collect_sinks, is_sink_grounded,
                                              cross_file_grounded)
            from frame.sil.llm_triage import TriageConfig, LLMTriageClient
        except ImportError:
            return vulns
        config = self._llm_config or TriageConfig.from_env()
        if not getattr(config, "base_url", "") or not getattr(config, "model", ""):
            if self.verbose:
                print("[Scanner] LLM detect requested but no endpoint/model; skipping.")
            return vulns
        # Supported languages send only files whose program has a source or a sink (avoid
        # calling the model on every file). For an unsupported language (LLM-only mode) the
        # user explicitly opted in with --ai, so detection always runs.
        if self.frontend is not None and not is_detection_candidate(source_code, bool(vulns), program):
            return vulns
        if self._llm_client is None:
            self._llm_client = LLMTriageClient(config)
        existing_cwes = {v.cwe_id for v in vulns}
        # detect_agentic uses read_file/grep tools when config.repo_root is set
        # (cross-file flows), else falls back to single-file detection.
        new = detect_agentic(source_code, self.language, filename, config, self._llm_client)
        sinks = collect_sinks(program) if program is not None else []
        # Cross-file grounding (v2): collect sink kinds from the files the agent
        # explored, so a finding whose sink lives in another file can be verified.
        explored_kinds = set()
        repo_root = getattr(config, "repo_root", "")
        explored = getattr(self._llm_client, "_explored", None) or set()
        # Grounding needs a symbolic frontend to translate explored files; in
        # LLM-only mode (unsupported language) there is none, so findings stay
        # LLM-tier (correct -- no symbolic verification is available).
        if repo_root and explored and self.frontend is not None:
            root = os.path.realpath(repo_root)
            for rel in explored:
                try:
                    fp = os.path.realpath(os.path.join(root, str(rel).lstrip("/")))
                    if fp.startswith(root) and os.path.isfile(fp):
                        prog2 = self.frontend.translate(
                            open(fp, encoding="utf-8", errors="replace").read(), rel)
                        explored_kinds |= {k for _, k in collect_sinks(prog2)}
                except Exception:
                    continue
        added = []
        for v in new:
            if v.cwe_id in existing_cwes:   # don't duplicate a proven finding
                continue
            grounded = (sinks and is_sink_grounded(v.cwe_id, v.line, sinks)) \
                or cross_file_grounded(v.cwe_id, explored_kinds)
            if grounded:
                # Grounded in a real sink Frame recognizes (same file or a file the
                # agent explored) -> higher-confidence tier.
                v.source_var = "llm_verified"
                v.evidence = "llm-verified"
                v.confidence = max(v.confidence, 0.9)
                v.description = v.description.replace(
                    "[LLM-detected]", "[LLM-detected, sink-verified]")
            added.append(v)
        return list(vulns) + added

    def scan_file(self, filepath: str) -> ScanResult:
        """
        Scan a source file for vulnerabilities.

        Args:
            filepath: Path to source file

        Returns:
            ScanResult with vulnerabilities found
        """
        path = Path(filepath)
        self.use_project_packs(path)

        if not path.exists():
            result = ScanResult(filename=str(path))
            result.errors.append(f"File not found: {filepath}")
            return result

        # Use utf-8-sig to automatically strip BOM (common in C# files)
        try:
            source_code = path.read_text(encoding='utf-8-sig', errors='replace')
        except OSError as e:
            # An unreadable file (permissions, vanished mid-scan) must not stop
            # a directory scan: report it as this file's error and move on.
            result = ScanResult(filename=str(path))
            result.errors.append(f"Could not read {filepath}: {e.strerror or e}")
            return result

        # Auto-detect language from extension if not already set correctly
        detected_lang = language_for_file(path, source_code, self.language)

        # If detected language differs from current, update
        if detected_lang != self.language:
            self.language = detected_lang
            self.frontend = self._get_frontend(detected_lang)

        # The C/C++ project pre-passes (escapers, type facts) run after __init__, so a frontend
        # built there (or reused across files when the language does not change) must be refreshed
        # with the current project data; otherwise a cross-file typedef or escaper is lost.
        if detected_lang in ("c", "cpp") and self.frontend is not None:
            self.frontend.project_escapers = getattr(self, "_c_escapers", None) or {}
            self.frontend.project_types = getattr(self, "_c_types", None)
            self.frontend.project_exports = getattr(self, "_c_exports", None) or {}

        # Minified and generated artifacts are not source: they are build output,
        # they are never the file a security advisory points at, and analysing them
        # costs enormous time for no signal (a single 277KB line of bundled JS can
        # burn minutes of CPU). Detect them structurally, by line geometry, rather
        # than by filename, so the check does not depend on naming conventions.
        if is_generated_source(source_code):
            result = ScanResult(filename=str(path))
            result.warnings.append(
                "Skipped: file looks generated or minified (extremely long lines)")
            return result

        if self._project is not None:
            translator = self._project.translator_for(path)
            if translator is not None:
                return self.scan(source_code, str(path), program=translator.program,
                                 translator=translator)
        if detected_lang in ("c", "cpp") and self._c_cross is not None:
            translator = self._c_cross.translator_for(path)
            if translator is not None:
                return self.scan(source_code, str(path), program=translator.program,
                                 translator=translator)
        return self.scan(source_code, str(path))

    @staticmethod
    def _is_generated_output_dir(path: Path) -> bool:
        """Does `path` look like generated/compiled output rather than
        hand-written source? True when it holds a build-tool marker
        (`tsconfig.tsbuildinfo`, `CMakeCache.txt`) or a source map (`*.map`) at
        its top level or one level down -- compiled JS mirrors the source tree
        under `build/<pkg>/`. Cheap: a couple of stats and at most a two-level
        directory listing, paid once per candidate build/dist/out directory."""
        for marker in _GENERATED_OUTPUT_MARKERS:
            if (path / marker).is_file():
                return True
        try:
            with os.scandir(path) as entries:
                for e in entries:
                    if e.is_file() and e.name.endswith(".map"):
                        return True
                    if e.is_dir():
                        try:
                            with os.scandir(e.path) as subs:
                                if any(s.is_file() and s.name.endswith(".map") for s in subs):
                                    return True
                        except OSError:
                            pass
        except OSError:
            pass
        return False

    @staticmethod
    def _is_excluded_dir_member(
            filepath: Path, root: Path,
            excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]]) -> bool:
        """Does `filepath` sit under one of `excluded_dirs`, relative to `root`?

        Only directory components between `root` and the file are checked --
        never the filename itself, and never anything above `root` -- so a
        scan root that itself happens to be named (or nested in) an excluded
        directory still has its own files scanned normally.

        An entry in `excluded_dirs` is either a plain string, matched against
        any single directory component, or a tuple of components that must
        appear consecutively (e.g. `(".claude", "worktrees")` matches
        `.claude/worktrees/...` but not a bare `.claude/hooks/...`).

        The single name `"venv"` is a special case: it collides with
        CPython's own `venv` stdlib package and is a plausible real source
        directory name, so it only counts as a virtualenv -- and is only
        excluded -- when it actually contains `pyvenv.cfg`, the marker every
        `venv`/`virtualenv`-created environment carries. `.venv` has no such
        ambiguity and is excluded unconditionally.
        """
        if not excluded_dirs:
            return False
        try:
            rel_parts = filepath.relative_to(root).parts
        except ValueError:
            # Not actually under `root` (e.g. a differently-resolved symlink) --
            # conservative default is to scan it, never to inspect components
            # above `root` that this guarantee was never meant to cover.
            return False
        dir_parts = rel_parts[:-1]  # drop the filename: only dirs can match
        if not dir_parts:
            return False

        single = {e for e in excluded_dirs if isinstance(e, str)}
        multi = [e for e in excluded_dirs if isinstance(e, tuple) and e]

        for i, part in enumerate(dir_parts):
            if part in GENERATED_OUTPUT_DIRS:
                # Generated output (build/dist/out) is skipped only when it
                # actually looks generated -- a hand-written source dir of that
                # name is still scanned. Disabled with the defaults (the early
                # `not excluded_dirs` return above covers --no-default-excludes).
                gen_dir = root.joinpath(*dir_parts[:i + 1])
                if FrameScanner._is_generated_output_dir(gen_dir):
                    return True
            if part not in single:
                continue
            if part == "venv":
                venv_dir = root.joinpath(*dir_parts[:i + 1])
                if not (venv_dir / "pyvenv.cfg").is_file():
                    continue
            return True

        for seq in multi:
            n = len(seq)
            for i in range(len(dir_parts) - n + 1):
                if tuple(dir_parts[i:i + n]) == seq:
                    return True
        return False

    def scan_directory(self, dirpath: str, pattern: Optional[str] = "**/*.py",
                        exclude_dirs: Optional[Iterable[Union[str, Tuple[str, ...]]]] = None,
                        extensions: Optional[Iterable[str]] = None,
                        only_files: Optional[Iterable[Union[str, Path]]] = None,
                        cross_file: bool = True,
                        cross_file_limit: int = DEFAULT_CROSS_FILE_LIMIT,
                        project_root: Optional[Union[str, Path]] = None
                        ) -> List[ScanResult]:
        """
        Scan all matching files in a directory.

        Args:
            dirpath: Directory path
            pattern: Glob pattern for files. None scans every file with a
                supported source extension (`EXTENSION_LANGUAGES`), each in
                its own language -- what a mixed-language repository needs.
            extensions: With `pattern=None`, scan only these extensions
                (e.g. `language_extensions("java")`).
            only_files: Scan only these files (e.g. what `git diff` names),
                still subject to the pattern/extensions and the excludes. Files
                outside `dirpath` are ignored. With `cross_file` the scan widens
                to the files a change to these can affect (see below).
            cross_file: Follow taint across the imports of Python and JS/TS
                files (`ProjectIndex`): a handler that passes request data to a
                helper in another file, or calls a helper that returns it, is
                one flow. With `only_files`, the scan covers those files, the
                files that import them (their callee summaries changed), and
                everything those import (so each is analysed exactly as a full
                scan would). `last_project_scope` says what was done.
            cross_file_limit: Most files a cross-file analysis spans.
            exclude_dirs: Directory names (or component-sequence tuples) to
                skip anywhere under `dirpath` (matched against path
                components relative to `dirpath`, so a scan root that itself
                sits inside such a directory is not affected). Defaults to
                `DEFAULT_EXCLUDED_SCAN_DIRS` -- VCS/IDE/dependency/build
                state such as `.git` and `.claude/worktrees` that is not
                project source in the common case. Pass `[]` to disable
                filtering.

        Returns:
            List of ScanResult for each file
        """
        results = []
        dir_path = Path(dirpath)
        excluded_dirs = (DEFAULT_EXCLUDED_SCAN_DIRS if exclude_dirs is None
                          else frozenset(exclude_dirs))
        self.last_project_scope = None
        self.use_project_packs(project_root or dir_path)

        # The agentic detector can trace flows across files with its read_file and
        # grep tools, but only when it has a repo root; without one it silently
        # degrades to single-file analysis and cross-file flows are lost. A
        # directory scan knows the root, so supply it.
        self._default_repo_root(dir_path)

        # Repository-scale mode runs the LLM layer ONCE over the whole tree rather
        # than once per file. Per-file costs a session for every candidate, which is
        # unusable on real projects: the model re-derives the same context each time
        # and the wall clock scales with file count. The symbolic pass is unaffected
        # and still runs per file, so only the LLM tier changes.
        repo_scale = self.llm_repo_scale and self.llm_detect
        per_file_detect = self.llm_detect
        if repo_scale:
            self.llm_detect = False          # suppress the per-file LLM pass
        if self.hunt_authz or self.collect_programs:   # collect each file's program as it is scanned
            self._hunt_programs = []
            self._collecting_hunt_programs = True

        try:
            candidates = self._candidate_files(dir_path, pattern, extensions,
                                               excluded_dirs, only_files)
            if cross_file:
                candidates = self._start_project(
                    dir_path, pattern, extensions, excluded_dirs,
                    candidates, only_files is not None, cross_file_limit, project_root)
            self._c_escapers = self._project_c_escapers(candidates)
            self._c_types = self._project_c_types(candidates)
            self._c_exports = self._project_c_symbols(candidates)
            self._c_cross = self._build_c_cross(candidates, self._c_exports)
            order = self._project.order(candidates) if isinstance(self._project, _ProjectGroups) else candidates
            by_path: Dict[str, ScanResult] = {}
            for filepath in order:          # group by group, so each group's analysis is built once
                by_path[str(filepath)] = self.scan_file(str(filepath))
            results.extend(by_path[str(f)] for f in candidates)
        finally:
            self.llm_detect = per_file_detect
            self._collecting_hunt_programs = False
            self._project = None
            self._c_cross = None
            self._c_escapers = {}
            self._c_types = None
            self._c_exports = {}
            self._java_classes = {}

        if repo_scale:
            selected = None if only_files is None else {Path(r.filename).resolve() for r in results}
            results = self._apply_repo_scale_detect(dir_path, results, excluded_dirs, selected)

        if self.hunt_authz:
            selected = None if only_files is None else {Path(r.filename).resolve() for r in results}
            results = self._apply_hunt_authz(dir_path, results, excluded_dirs, selected)
            self._hunt_programs = []

        return results

    def _candidate_files(self, dir_path: Path, pattern: Optional[str],
                         extensions: Optional[Iterable[str]],
                         excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]],
                         only_files: Optional[Iterable[Union[str, Path]]] = None) -> List[Path]:
        """The files a directory scan covers: the glob (or the supported
        extensions), or `only_files` among them, minus excluded directories."""
        if only_files is not None:
            raw: Iterable[Path] = self._selected_files(dir_path, only_files, pattern, extensions)
        elif pattern is None:
            exts = {e.lower() for e in (extensions or EXTENSION_LANGUAGES)}
            walked = sorted(p for p in self._walk_files(dir_path, excluded_dirs)
                            if p.suffix.lower() in exts or not p.suffix)
            # The walk never entered an excluded directory: no per-file exclusion test.
            return [p for p in walked
                    if p.is_file() and (p.suffix or self._is_script(p, extensions))]
        else:
            raw = dir_path.glob(pattern)
        return [p for p in raw
                if p.is_file() and not self._is_excluded_dir_member(p, dir_path, excluded_dirs)
                and (p.suffix or pattern is not None or self._is_script(p, extensions))]

    @classmethod
    def _walk_files(cls, root: Path,
                    excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]]) -> Iterable[Path]:
        """Every file under `root`, never descending into an excluded directory. A directory is
        pruned exactly when a file inside it would be excluded (`_is_excluded_dir_member`), so the
        result equals `rglob("*")` filtered file by file; walking `.venv` or `node_modules` only to
        drop each file cost most of a scan's time in a large checkout."""
        for dirpath, dirnames, filenames in os.walk(root):
            here = Path(dirpath)
            if excluded_dirs:
                dirnames[:] = [d for d in dirnames
                               if not cls._is_excluded_dir_member(here / d / "_", root, excluded_dirs)]
            for f in filenames:
                yield here / f

    @staticmethod
    def _is_script(path: Path, extensions: Optional[Iterable[str]]) -> bool:
        """Is extensionless `path` a script in a language the scan covers?"""
        langs = {EXTENSION_LANGUAGES.get(e.lower()) for e in (extensions or EXTENSION_LANGUAGES)}
        return _script_language(path) in langs - {None}

    def _start_project(self, dir_path: Path, pattern: Optional[str],
                       extensions: Optional[Iterable[str]],
                       excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]],
                       selected: List[Path], narrowed: bool, limit: int,
                       root: Optional[Union[str, Path]] = None) -> List[Path]:
        """Build the cross-file project for this directory scan (sets
        `self._project` and `last_project_scope`) and return the files to scan:
        `selected` itself, or -- for a narrowed scan -- everything the selected
        files can affect. Without at least two Python/JS/TS files, or over
        `limit` files in a full scan, files are scanned alone."""
        from frame.sil.project import (
            ProjectContext, ProjectIndex, language_family)
        from frame.sil.fingerprints import project_root as resolve_project_root
        target = dir_path.resolve()
        base = resolve_project_root(dir_path, root)
        # A scan of a subdirectory still resolves imports rooted above it
        # (`from sqli.dao.student import ...` when scanning `sqli/`): the files
        # between the target and the project root are context, analysed as
        # callees/callers but never reported.
        widen = base != target and target.is_relative_to(base)
        context_note = None
        universe = None
        if widen:
            chosen = {s.resolve() for s in selected}
            context = [p for p in self._candidate_files(base, None, None, excluded_dirs)
                       if language_family(p) is not None and p.resolve() not in chosen]
            if len(selected) + len(context) > limit:     # decided before reading any of them
                widen = False
                context_note = (f"the project root {base} has more than {limit} Python/JS/TS files, so "
                                f"imports rooted above the scan target will not resolve "
                                f"(scan from the package root or raise --cross-file-limit)")
            else:
                universe = list(selected) + context
        if universe is None:
            universe = (self._candidate_files(dir_path, pattern, extensions, excluded_dirs)
                        if narrowed else selected)
        files = []
        for p in universe:
            if language_family(p) is None:
                continue
            try:
                if is_generated_source(p.read_text(encoding="utf-8-sig", errors="replace")):
                    continue
            except (OSError, UnicodeError):
                continue
            files.append(p)
        if len(files) < 2:
            if context_note:
                self.last_project_scope = {"cross_file": False, "reason": context_note}
            return selected
        groups_note = None
        over: Dict[str, int] = {}
        if not narrowed and not widen and len(files) > limit:
            # Imports resolve only within a language family (a Python import never names a
            # TypeScript file), so the limit is per family: a family within it keeps one
            # cross-file analysis, one over it is analysed in groups of files that import one
            # another, each within the limit (`_partition`).
            families: Dict[str, List[Path]] = {}
            for p in files:
                families.setdefault(language_family(p) or "", []).append(p)
            over = {f: len(ps) for f, ps in families.items() if len(ps) > limit}

        frontends: Dict[str, Any] = {}
        java = [p for p in files if language_for_file(str(p)) == "java"]
        if java:          # the project's Java classes, read before any file is translated
            from frame.sil.java_project_types import collect
            self._java_classes = collect(java, self._make_frontend("java").parser)

        def frontend_for(lang: str):
            if lang not in frontends:
                frontends[lang] = self._get_frontend(lang)
            return frontends[lang]

        index = ProjectIndex(base if widen else target, files,
                             lambda lang: frontend_for(lang).parser)
        original = {p.resolve(): p for p in files}
        if over:
            groups = _partition(index, over, limit)
            groups_note = (", ".join(f"{n} {f} files" for f, n in sorted(over.items()))
                           + f" exceed the cross-file limit ({limit}); they are analysed in groups of "
                           f"files that import one another ({len(groups) - 1} groups), and imports "
                           "between groups do not resolve (--cross-file-limit raises it)")
            groups = [g for g in groups if g]
            display = {k: str(original[index.modules[k].path]) for k in index.modules
                       if index.modules[k].path in original}
            self.last_project_scope = {
                "cross_file": True, "files": sum(len(g) for g in groups), "selected": len(selected),
                "truncated": False, "limit": limit, "complete": True, "groups": len(groups),
                "partitioned": groups_note}
            self._project = _ProjectGroups(index, groups, frontend_for, self.verbose, display,
                                           self.last_project_scope)
            return selected
        to_scan = selected
        scope_keys = list(index.modules)
        truncated = False
        if narrowed or widen:
            seeds = [k for k in (index.key_for(p) for p in selected) if k]
            closure = index.closure(seeds, limit)
            scope_keys, truncated = closure.files, closure.truncated
            if narrowed:
                in_scope = [original[index.modules[k].path] for k in scope_keys
                            if index.modules[k].path in original
                            and index.modules[k].path.is_relative_to(target)]
                others = [p for p in selected if index.key_for(p) is None]
                to_scan = in_scope + [p for p in others if p not in in_scope]
        display = {k: str(original[index.modules[k].path]) for k in index.modules
                   if index.modules[k].path in original}
        self._project = ProjectContext.build(index, scope_keys, frontend_for,
                                             verbose=self.verbose, display=display)
        self.last_project_scope = {
            "cross_file": True, "files": len(scope_keys), "selected": len(selected),
            "truncated": truncated, "limit": limit,
            "complete": not self._project.ipa.incomplete}
        if widen:
            self.last_project_scope["context_root"] = str(base)
        if context_note:
            self.last_project_scope["context"] = context_note
        return to_scan

    @staticmethod
    def _selected_files(dir_path: Path, only_files: Iterable[Union[str, Path]],
                        pattern: Optional[str],
                        extensions: Optional[Iterable[str]]) -> List[Path]:
        """`only_files` that lie under `dir_path` and match `pattern` (or, with no
        pattern, have one of `extensions`), as paths under `dir_path` the way a
        directory walk would name them."""
        root = dir_path.resolve()
        exts = {e.lower() for e in (extensions or EXTENSION_LANGUAGES)}
        globbed = {p.resolve() for p in dir_path.glob(pattern)} if pattern else None
        out = []
        for f in only_files:
            p = Path(f).resolve()
            if not p.is_relative_to(root):
                continue
            if globbed is not None and p not in globbed:
                continue
            if globbed is None and p.suffix.lower() not in exts and not (
                    not p.suffix and p.is_file() and FrameScanner._is_script(p, extensions)):
                continue
            out.append(dir_path / p.relative_to(root))
        return sorted(set(out))

    def _apply_repo_scale_detect(self, dir_path: Path,
                                 results: List[ScanResult],
                                 excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]] = frozenset(),
                                 selected: Optional[set] = None
                                 ) -> List[ScanResult]:
        """Run one repository-wide LLM detection pass and merge its findings.

        Findings are attached to the ScanResult for the file they name, creating one
        if the file was not otherwise scanned (the model may legitimately flag a file
        the glob did not match). That legitimate case is exactly how an excluded
        directory could sneak back in: the agent's own read_file/grep tools are not
        limited to the glob's matches, so a newly-created result is still checked
        against `excluded_dirs` before being kept. Fail-safe: any error leaves the
        symbolic results untouched, because a broken LLM tier must never discard
        proven findings. With `selected` (a narrowed scan, e.g. `--changed`), a
        finding in a file outside it is dropped.
        """
        try:
            from frame.sil.llm_detect import detect_repo
            from frame.sil.llm_triage import TriageConfig
        except ImportError:
            return results
        try:
            config = self._llm_config or TriageConfig.from_env()
            if not getattr(config, "base_url", "") or not getattr(config, "model", ""):
                if self.verbose:
                    print("[Scanner] repo-scale detect requested but no endpoint/model.")
                return results
            resolved_root = dir_path.resolve()
            found = detect_repo(str(resolved_root), self.language, config, self._llm_client)
        except Exception as e:
            if self.verbose:
                print(f"[Scanner] repo-scale detect failed: {e}")
            return results

        by_file = {r.filename: r for r in results}
        for vuln in found or []:
            target = getattr(vuln, "location", "") or ""
            if not target:
                continue
            if selected is not None and Path(target).resolve() not in selected:
                continue
            result = by_file.get(target)
            if result is None:
                if self._is_excluded_dir_member(Path(target), resolved_root, excluded_dirs):
                    if self.verbose:
                        print(f"[Scanner] repo-scale finding dropped, "
                              f"path is under an excluded directory: {target}")
                    continue
                result = ScanResult(filename=target)
                by_file[target] = result
                results.append(result)
            # Additive per (file, CWE): never displace a symbolic finding.
            if not any(v.cwe_id == vuln.cwe_id for v in result.vulnerabilities):
                result.vulnerabilities.append(vuln)
        return results

    def _apply_hunt_authz(self, dir_path: Path,
                          results: List[ScanResult],
                          excluded_dirs: FrozenSet[Union[str, Tuple[str, ...]]] = frozenset(),
                          selected: Optional[set] = None
                          ) -> List[ScanResult]:
        """Run one repository-wide agentic authorization / business-logic hunt and merge
        its findings. The agent reasons over the engine's own handler facts (the project
        program, captured as `self._hunt_program`) where a frontend exists, and falls back
        to a grep/read_file hunt otherwise. Findings are the LLM tier (`llm_verified` /
        `llm_detect`), attached to the file they name. Fail-safe: any error leaves the
        symbolic results untouched -- a broken LLM tier must never drop proven findings.
        """
        # How the hunt ended (`llm_hunt.hunt_authz`'s status, or why it never ran). Fail-safe
        # returns below look the same as a hunt that found nothing, so callers that measure the
        # hunt (benchmarks) read this instead of guessing from an empty finding list.
        self.last_hunt_status = {"stop": "not_run"}
        try:
            from frame.sil.llm_hunt import hunt_authz
            from frame.sil.llm_triage import TriageConfig
        except ImportError:
            return results
        try:
            config = self._llm_config or TriageConfig.from_env()
            if not getattr(config, "base_url", "") or not getattr(config, "model", ""):
                self.last_hunt_status = {"stop": "no_endpoint"}
                if self.verbose:
                    print("[Scanner] hunt-authz requested but no endpoint/model.")
                return results
            resolved_root = dir_path.resolve()
            symbolic = [v for r in results for v in r.vulnerabilities]
            found = hunt_authz(self._hunt_programs, symbolic, str(resolved_root),
                               config, self._llm_client, language=self.requested_language or "",
                               dynamic=self.hunt_dynamic, interpreter=self.hunt_interpreter,
                               status=self.last_hunt_status, **self.hunt_options)
        except Exception as e:
            self.last_hunt_status = {"stop": "exception", "error": type(e).__name__}
            if self.verbose:
                print(f"[Scanner] hunt-authz failed: {e}")
            return results

        by_file = {r.filename: r for r in results}
        for vuln in found or []:
            target = getattr(vuln, "location", "") or ""
            if not target:
                continue
            if selected is not None and Path(target).resolve() not in selected:
                continue
            result = by_file.get(target)
            if result is None:
                if self._is_excluded_dir_member(Path(target), resolved_root, excluded_dirs):
                    continue
                result = ScanResult(filename=target)
                by_file[target] = result
                results.append(result)
            # Additive, and never a duplicate of an existing finding at the same line+CWE.
            if not any(v.cwe_id == vuln.cwe_id and v.line == vuln.line
                       for v in result.vulnerabilities):
                result.vulnerabilities.append(vuln)
        return results

    def _default_repo_root(self, dir_path: Path) -> None:
        """Point the LLM layer's investigation tools at the directory being scanned.

        Only fills in a root that is not already configured, so `scan --root` still
        wins. No-op when the LLM layer is off.
        """
        if not (self.llm_detect or self.llm_triage or self.hunt_authz):
            return
        try:
            from frame.sil.llm_triage import TriageConfig
        except ImportError:
            return
        try:
            if self._llm_config is None:
                self._llm_config = TriageConfig.from_env()
            if not getattr(self._llm_config, "repo_root", ""):
                self._llm_config.repo_root = str(dir_path.resolve())
        except Exception:
            pass   # never let this break a scan

    def _process_check(self, check: VulnerabilityCheck) -> Optional[Vulnerability]:
        """
        Process a vulnerability check, optionally verifying with Frame.

        Returns:
            Vulnerability if confirmed, None otherwise
        """
        witness_str = None

        verified = False
        verification_failed = False
        if self.verify and self.checker:
            # Verify using incorrectness logic
            # Key insight: incorrectness logic proves bugs ARE reachable
            # - SAT (reachable) → definitely a bug (zero false positives)
            # - UNSAT (not reachable) → NOT a bug (filter it out)
            try:
                # Use the appropriate checker method based on vulnerability type
                report = self._verify_check(check)

                if report.reachable:
                    verified = True
                    # Extract witness
                    if report.witness:
                        witness_str = str(report.witness)
                else:
                    # Bug is NOT reachable - this is a false positive, filter it out
                    if self.verbose:
                        print(f"[Scanner] Filtering out unreachable bug: {check.vuln_type.value}")
                    return None

            except Exception as e:
                if self.verbose:
                    print(f"[Scanner] Verification error: {e}")
                # If verification throws an exception, be conservative and report
                verification_failed = True

        # Create vulnerability object
        severity = self.SEVERITY_MAP.get(check.vuln_type, Severity.MEDIUM)
        cwe_id = self.CWE_MAP.get(check.vuln_type)

        # Proof-carrying findings (Phase 5): carry the concrete witness the engine
        # computed, stamped with this finding's CWE, through to the finding.
        proof = getattr(check, "proof", None)
        if proof and cwe_id and "cwe" not in proof:
            proof = {**proof, "cwe": cwe_id}

        # Set confidence based on verification status
        # - verified: highest confidence (formal proof of reachability)
        # - verification error: medium confidence (taint analysis found it, verification had issues)
        # - no verification mode: lower confidence
        if verified:
            confidence = 1.0
        elif verification_failed:
            confidence = 0.7  # Verification had errors, but taint analysis found it
        else:
            confidence = 0.8  # No verification mode

        return Vulnerability(
            type=check.vuln_type,
            severity=severity,
            location=check.location.file,
            line=check.location.line,
            column=check.location.column,
            description=check.description,
            procedure=check.procedure_name,
            source_var=check.source_var,
            source_location=str(check.source_location) if check.source_location else "",
            sink_type=check.sink_type,
            data_flow=check.data_flow_path,
            witness=witness_str,
            confidence=confidence,
            cwe_id=cwe_id,
            evidence=evidence_of_check(verified, bool(check.source_var and check.sink_type)),
            sink_call=getattr(check, "sink_call", ""),
            category="ai" if getattr(check, "source_kind", "") in ("llm", "retrieved") else "",
            proof=proof,
        )

    def _confirm_proofs(self, result: "ScanResult", source_code: str, filename: str) -> None:
        """Proof-carrying findings (Phase 5): run each directly constructible C
        integer/out-of-bounds finding under sanitizers. An observed fault raises the
        finding to `exploit-confirmed` and records the run on its proof; anything
        else leaves the finding untouched. Writes the reproduction test to
        `proof_tests_dir` when that is set and the finding is confirmed."""
        if self.language not in ("c", "cpp", "c++"):
            return
        from frame.sil.proof_run import confirm_c_integer_proof
        from frame.sil.proof_tests import c_integer_test
        for vuln in result.vulnerabilities:
            proof = vuln.proof
            if not proof:
                continue
            if proof.get("constructible"):
                try:
                    run = confirm_c_integer_proof(source_code, vuln.procedure, proof)
                except Exception as exc:                   # never let confirmation break a scan
                    proof["run"] = {"status": "error", "detail": str(exc)}
                    continue
                proof["run"] = {"status": run.status, "detail": run.detail}
                if not run.confirmed:
                    continue
                vuln.evidence = "exploit-confirmed"
                if self.proof_tests_dir:
                    self._write_proof_test(vuln, source_code, filename, c_integer_test)
            elif self.reproduce_proofs:
                self._reproduce_proof(vuln, source_code, filename)

    def _reproduce_proof(self, vuln: "Vulnerability", source_code: str, filename: str,
                         must_call: Optional[str] = None) -> None:
        """Non-constructible finding: drive a seeded agent to write a reproduction
        program (frame/sil/proof_reproduce.py). On an observed sanitizer fault the
        finding is raised to `exploit-confirmed` and its test recorded/written. Uses
        the [llm] endpoint; any failure leaves the finding untouched. `must_call` (the
        finding's own function) makes the agent drive it rather than replicate the fault
        in `main`; when None it is derived from the finding's procedure."""
        proof = vuln.proof or {}
        if self._llm_config is None:
            try:
                from frame.sil.llm_triage import TriageConfig
                self._llm_config = TriageConfig.from_env()
            except Exception:
                self._llm_config = None
        if not getattr(self._llm_config, "base_url", ""):
            proof["run"] = {"status": "skipped", "detail": "no LLM endpoint configured"}
            return
        try:
            from frame.sil.proof_reproduce import reproduce_c_finding
            if must_call is None:
                proc = vuln.procedure or ""
                must_call = proc if proc.isidentifier() and proc not in ("main", "<module>") else None
            rep = reproduce_c_finding(source_code, proof, self._llm_config, must_call=must_call)
        except Exception as exc:                           # never let reproduction break a scan
            proof["run"] = {"status": "error", "detail": str(exc)}
            return
        proof["run"] = {"status": "reproduced" if rep.reproduced else "not-reproduced",
                        "detail": rep.detail, "mode": "agent"}
        if not rep.reproduced:
            return
        vuln.evidence = "exploit-confirmed"
        if self.proof_tests_dir and rep.test_source:
            out_dir = Path(self.proof_tests_dir)
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                stem = re.sub(r"[^A-Za-z0-9_.-]", "_",
                              f"{(proof.get('cwe') or 'proof')}_{vuln.procedure}_{vuln.line}")
                path = out_dir / f"{stem}.c"
                path.write_text(rep.test_source)
                proof["test_path"] = str(path)
            except OSError as exc:
                proof["run"]["detail"] = f"reproduced; could not write test: {exc}"

    @staticmethod
    def _enclosing_function(program, line: Optional[int]) -> Optional[str]:
        """The project function whose lowered instructions cover `line`, resolved from the
        IR (not by parsing text). Used as the `must_call` anti-forgery guard so a witness-
        less reproduction must drive the finding's own function."""
        if program is None or not isinstance(line, int):
            return None
        for name, proc in getattr(program, "procedures", {}).items():
            if not name.isidentifier() or name in ("main", "<module>"):
                continue
            try:
                if any(getattr(i, "line", None) == line for i in proc.get_all_instrs()):
                    return name
            except Exception:
                continue
        return None

    def _reproduce_suspected(self, result: "ScanResult", source_code: str,
                             filename: str, program=None) -> None:
        """Attempt a sanitizer reproduction of every suspected C memory finding that the
        solver-proof pass did not already handle -- structural tier-2 findings and LLM-
        detected ones, which carry no witness. A finding whose CWE a sanitizer can observe
        is driven by a seeded agent; an observed fault raises it to `exploit-confirmed`
        and attaches a proof recording the run. Never lowers a finding, never runs code
        the solver-proof pass already ran, and fails safe on any error."""
        if self.language not in ("c", "cpp", "c++"):
            return
        from frame.sil.proof_reproduce import SANITIZER_OBSERVABLE_CWES, finding_proof_spec
        lines = source_code.splitlines()
        for vuln in result.vulnerabilities:
            if vuln.evidence == "exploit-confirmed":
                continue                                   # already confirmed (step 6b)
            if vuln.proof and (vuln.proof.get("run") or {}).get("status"):
                continue                                   # the solver-proof pass tried this one
            cwe = getattr(vuln, "cwe_id", None)
            if not cwe or cwe not in SANITIZER_OBSERVABLE_CWES:
                continue
            sink_line = ""
            if isinstance(vuln.line, int) and 1 <= vuln.line <= len(lines):
                sink_line = lines[vuln.line - 1].strip()
            spec = finding_proof_spec(cwe, vuln.procedure, vuln.line,
                                      vuln.description or vuln.type, sink_line)
            vuln.proof = spec
            self._reproduce_proof(vuln, source_code, filename,
                                  must_call=self._enclosing_function(program, vuln.line))

    def _write_proof_test(self, vuln: "Vulnerability", source_code: str,
                          filename: str, c_integer_test) -> None:
        """Write a confirmed finding's reproduction harness into `proof_tests_dir`
        as a standalone, self-contained C file (the scanned source plus a `main`
        that calls the function with the triggering inputs), a regression guard that
        must stop faulting once the bug is fixed."""
        proof = vuln.proof or {}
        inputs = proof.get("inputs") or {}
        harness = c_integer_test(vuln.procedure, list(inputs.keys()), inputs,
                                 cwe=proof.get("cwe"), trigger=proof.get("trigger", ""))
        if harness is None:
            return
        out_dir = Path(self.proof_tests_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        stem = re.sub(r"[^A-Za-z0-9_.-]", "_",
                      f"{(proof.get('cwe') or 'proof')}_{vuln.procedure}_{vuln.line}")
        path = out_dir / f"{stem}.c"
        try:
            path.write_text(source_code.rstrip() + "\n\n" + harness)
            proof["test_path"] = str(path)
        except OSError as exc:
            proof["run"] = {**(proof.get("run") or {}),
                            "detail": f"could not write test: {exc}"}

    def _deduplicate_vulnerabilities(self, vulns: List[Vulnerability]) -> List[Vulnerability]:
        """
        Remove duplicate vulnerability reports.

        Duplicates occur when:
        - Same vulnerability type at same location (line) in same procedure
        - Same CWE at same location (even different vuln types if same underlying issue)
        - A synthetic file-wide pass reports the same CWE on several lines
        - Two analyzers report the same line and CWE under different procedure names

        Priority: Keep the highest severity, most detailed report.
        """
        if not vulns:
            return vulns

        # IDOR/authz findings are PER-ENDPOINT: every route/handler is a distinct
        # finding, so they must not be collapsed by the windowed / one-per-file
        # dedup below (which exists to squash repeated taint-flow reports of the
        # same bug). Pull them out, dedup them per (procedure, selector), re-attach.
        from frame.sil.translator import VulnType as _VT
        idor_vulns = [v for v in vulns if v.type == _VT.IDOR]
        vulns = [v for v in vulns if v.type != _VT.IDOR]
        # A hardcoded credential is one literal: two on nearby lines are two credentials, not
        # one flow reported twice, so they skip the windowed merge too (exact duplicates only).
        secret_vulns = [v for v in vulns if v.type == _VT.HARDCODED_SECRET]
        vulns = [v for v in vulns if v.type != _VT.HARDCODED_SECRET]

        is_better = _vuln_is_better

        # Phase 1: Group by exact location (line, procedure, vuln_type/cwe)
        exact_seen = {}  # key -> best vulnerability

        for vuln in vulns:
            # Primary key: same line, procedure, and vulnerability type
            primary_key = (vuln.line, vuln.procedure, vuln.type.value)

            # Secondary key: same line, procedure, and CWE (for related vulns)
            secondary_key = (vuln.line, vuln.procedure, vuln.cwe_id) if vuln.cwe_id else None

            # Check if we've seen this vulnerability
            existing = exact_seen.get(primary_key)
            if existing is None and secondary_key:
                existing = exact_seen.get(secondary_key)

            if existing is None:
                # New vulnerability
                exact_seen[primary_key] = vuln
                if secondary_key:
                    exact_seen[secondary_key] = vuln
            elif is_better(vuln, existing):
                exact_seen[primary_key] = vuln
                if secondary_key:
                    exact_seen[secondary_key] = vuln

        # Extract unique from Phase 1
        phase1_vulns = []
        seen_ids = set()

        for vuln in vulns:
            primary_key = (vuln.line, vuln.procedure, vuln.type.value)
            best = exact_seen.get(primary_key)
            if best is not None:
                vuln_id = (best.line, best.column, best.procedure, best.type.value, best.cwe_id)
                if vuln_id not in seen_ids:
                    phase1_vulns.append(best)
                    seen_ids.add(vuln_id)

        # (There is no line-window merge. A 5-line window used to fold
        # same-CWE findings together as "control-flow variants"; measured on
        # 1,500 npm files, 600 OWASP Java and 500 OWASP Python files it merged
        # only distinct call sites -- and it hid a new sink added beside a known
        # one behind a baseline. Phase 1 already merges reports of one line.)
        final_vulns = phase1_vulns

        # Phase 3: a synthetic file-wide pass (`<module-proto-pollution>`,
        # `<cookie-secure>-0`, ...) reports one finding per (file, CWE): it flags
        # every matching line of a file, and its per-line reports are one issue.
        # A real function keeps each distinct sink: a second injectable query added to a
        # function that already has one is a new finding, and five injectable
        # endpoints in one controller are five. (Benchmarks that score one label
        # per file collapse further with `collapse_per_file_cwe`.)
        from frame.sil.fingerprints import normalize_procedure
        deduplicated = _keep_best_per_key(
            final_vulns,
            lambda v: (v.location, normalize_procedure(v.procedure), v.cwe_id)
            + (() if (v.procedure or "").startswith("<") else (v.line,)))
        # Phase 4: two analyzers reporting the same line under different
        # procedure names (`main` and `<interprocedural-analysis>`) are one finding.
        deduplicated = _keep_best_per_key(
            deduplicated, lambda v: (v.location, v.line, v.cwe_id))

        # Re-attach IDOR findings, deduped per endpoint+selector (one per distinct
        # procedure + attacker-controlled selector), not per file.
        idor_seen = {}
        for v in idor_vulns:
            key = (v.location, v.procedure, v.source_var, v.cwe_id)
            existing = idor_seen.get(key)
            if existing is None or is_better(v, existing):
                idor_seen[key] = v
        deduplicated.extend(idor_seen.values())
        secret_seen: dict = {}
        for v in secret_vulns:
            key = (v.location, v.line, v.cwe_id)
            if key not in secret_seen or is_better(v, secret_seen[key]):
                secret_seen[key] = v
        deduplicated.extend(sorted(secret_seen.values(), key=lambda v: (v.location, v.line)))

        return deduplicated

    def _tag_test_code(self, vulns: List[Vulnerability], program: Program) -> None:
        """Findings in test code (by the program, `test_code.py`) get `context: "test"`; a
        credential found only by its variable's name drops to low there (a test's password is a
        fixture). A provider-format credential keeps its severity: it may be real."""
        if not vulns:
            return
        from frame.sil.test_code import test_framework
        if test_framework(program, self.language) is None:
            return
        for v in vulns:
            v.context = "test"
            if v.type == VulnType.HARDCODED_SECRET and v.procedure != "<literal>":
                v.severity = Severity.LOW

    def _filter_by_confidence(self, vulns: List[Vulnerability], source_code: str) -> List[Vulnerability]:
        """
        Filter vulnerabilities by confidence threshold and context.

        1. Apply confidence threshold (default 0.7)
        2. Reduce confidence for detections with safe patterns nearby
        3. Filter out low-confidence results

        Args:
            vulns: List of vulnerabilities to filter
            source_code: Original source code for context analysis

        Returns:
            Filtered list of high-confidence vulnerabilities
        """
        if not vulns:
            return vulns

        MIN_CONFIDENCE = 0.7

        filtered = []
        for vuln in vulns:
            adjusted_confidence = vuln.confidence

            # Check for common "safe" patterns that reduce confidence
            # Pattern: variable is checked before use
            if vuln.type == VulnType.NULL_DEREFERENCE:
                # If there's a NULL check nearby, reduce confidence
                context_start = max(0, vuln.line - 5)
                context_end = min(len(source_code.split('\n')), vuln.line + 2)
                context_lines = source_code.split('\n')[context_start:context_end]
                context = '\n'.join(context_lines)
                if vuln.source_var:
                    if f'if ({vuln.source_var}' in context or f'if({vuln.source_var}' in context:
                        adjusted_confidence *= 0.6
                    if f'{vuln.source_var} != NULL' in context or f'{vuln.source_var} == NULL' in context:
                        adjusted_confidence *= 0.6

            # Update confidence and filter
            vuln.confidence = adjusted_confidence
            if adjusted_confidence >= MIN_CONFIDENCE:
                filtered.append(vuln)

        return filtered

    def _verify_check(self, check: VulnerabilityCheck) -> BugReport:
        """Verify vulnerability check using Frame's incorrectness checker

        Note: Incorrectness logic is designed for memory safety bugs (null deref, UAF, etc.)
        where we can prove reachability of error states. For taint flow vulnerabilities,
        the symbolic execution has already proven that data flows from source to sink,
        so we mark them as verified without additional Z3 checks.
        """
        from frame.checking.incorrectness import BugReport, BugType

        # Taint-based vulnerabilities: already proven through symbolic taint analysis
        # The formula encodes Source * Taint * Sink which would fail SepConj self-composition
        taint_based_vulns = {
            VulnType.SQL_INJECTION,
            VulnType.XSS,
            VulnType.COMMAND_INJECTION,
            VulnType.PATH_TRAVERSAL,
            VulnType.SSRF,
            VulnType.LDAP_INJECTION,
            VulnType.XPATH_INJECTION,
            VulnType.WEAK_HASH,
            VulnType.WEAK_CRYPTOGRAPHY,
            VulnType.INSECURE_RANDOM,
            VulnType.INSECURE_COOKIE,
            VulnType.INSECURE_COOKIE_HTTPONLY,
            VulnType.CSRF,
            VulnType.TRUST_BOUNDARY_VIOLATION,
            VulnType.SENSITIVE_DATA_EXPOSURE,
            VulnType.IDOR,
        }

        if check.vuln_type in taint_based_vulns:
            # For taint flow: symbolic execution already proved the flow exists
            # Mark as reachable (verified)
            return BugReport(
                reachable=True,
                bug_type=BugType.TAINT_FLOW,
                description=f"Taint flow verified by symbolic execution: {check.vuln_type.value}",
                witness=None,
                confidence=1.0
            )

        # Memory safety bugs: use full incorrectness logic
        if check.vuln_type == VulnType.NULL_DEREFERENCE:
            # Incorrectness logic: is `pc * null_deref(p)` satisfiable? The path
            # condition the translator proved p nil under is the precondition; a
            # SAT answer comes with a concrete witness, UNSAT drops the finding.
            from frame.core.ast import And as _And, True_ as _True
            pre = _True()
            for fact in (check.path_condition or []):
                pre = fact if isinstance(pre, _True) else _And(pre, fact)
            return self.checker.check_null_dereference(pre, check.tainted_var)
        elif check.vuln_type == VulnType.USE_AFTER_FREE:
            return self.checker.check_bug_reachability(
                check.formula,
                check.formula
            )
        elif check.vuln_type == VulnType.DOUBLE_FREE:
            return self.checker.check_bug_reachability(
                check.formula,
                check.formula
            )
        else:
            # Unknown type - mark as verified to be safe
            return BugReport(
                reachable=True,
                bug_type=BugType.TAINT_FLOW,
                description=f"Unknown vulnerability type: {check.vuln_type.value}",
                witness=None,
                confidence=0.8
            )


    # Tier 2 (structural / AST-level) detection for hardcoded secrets.
    # Credential-named assignment targets whose value is a literal string.
    # Matched against the SIL (the normalized IR), so one rule covers every
    # language and only real `name = "literal"` assignments are flagged -- never
    # text inside comments or unrelated code. The names, values and word lists
    # are data: specs/data/secret-names.toml.
    _SECRET_NAMES = _load_secret_names()
    _SECRET_NAME_RULES = _SECRET_NAMES.name_rules            # (regex on target name, cwe, label)
    _CONNSTR_SECRET = _SECRET_NAMES.connection_string        # "Server=db;Password=s3cret;"
    _SECRET_VALUE_PLACEHOLDERS = _SECRET_NAMES.placeholders

    # Value-shape gate for the name-based rules (Rule A). The target name only
    # says the variable is *about* a credential; constants such as
    # `SSH_AUTH_PRIVATE_KEY = "ssh-privatekey"` (a secret's field name),
    # `SA_PRIVATE_KEY_NAME = "sa.key"` (a filename) or
    # `EC_PRIVATE_KEY_BLOCK_TYPE = "EC PRIVATE KEY"` (a PEM label) hold no
    # secret. A literal is suppressed only when, in order:
    #   1. it is NOT key material and carries no known credential prefix
    #      (veto: such values are always reported);
    #   2. it has a strict non-secret shape: PEM block-type label, bare PEM
    #      armor line, key/cert filename, filesystem path, or placeholder; or
    #   3. it is identifier-shaped (lowercase words joined by - _ . or
    #      UPPER_SNAKE) AND tied to the target name: the name carries a
    #      descriptor token (`..._ENV`, `...Name`, `...Field`, `...Path`, ...),
    #      or every value token echoes a name token / a concatenation of
    #      adjacent name tokens / a structural word (id, name, field, ...).
    #      A Kubernetes qualified key (`<dns-subdomain>/<name>`, e.g.
    #      "csi.storage.k8s.io/node-expand-secret-name") is judged by its
    #      name part under the same tie-to-name test; or
    #   4. it exactly matches a standard HTTP auth header / scheme name
    #      ("Authorization", "X-Api-Key", "Bearer", ...; case-insensitive,
    #      exact match only) and the target is not password-named -- "cookie"
    #      or "basic" is a plausible weak password.
    # Everything else is reported as before -- human passwords are low
    # entropy by nature ("hunter2pass", "super-secret-key"), so the gate never
    # requires positive evidence of a secret.
    # Literal values arrive with escapes unprocessed (a "\n" in source is the
    # two characters backslash + n), so newline matching accepts both forms.
    _PEM_WITH_BODY = _SECRET_NAMES.pem_with_body
    _KNOWN_CREDENTIAL = _SECRET_NAMES.known_credential
    # Credential prefixes at any length: a value carrying one is never
    # suppressed, even when too short to be a full-format token.
    _CREDENTIAL_PREFIX = _SECRET_NAMES.credential_prefix
    _HEX_BLOB = re.compile(r'[0-9a-f]{32,}|[0-9A-F]{32,}')
    _TOKEN_CHARS = re.compile(r'[A-Za-z0-9+/=_\-.~]+')
    _STRICT_NONSECRET_SHAPES = _SECRET_NAMES.not_secret
    # Identifier-shaped value: lowercase words joined by - _ . , or UPPER_SNAKE.
    _IDENTIFIER_VALUE = re.compile(r'[a-z][a-z0-9]*(?:[-_.][a-z0-9]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+')
    # Target-name tokens saying the constant describes/locates a secret, head nouns
    # that make a credential-named variable metadata about it, HTTP auth header and
    # scheme names, and the structural words a name-echoing value may carry.
    _NAME_DESCRIPTORS = _SECRET_NAMES.name_descriptors
    _LEADING_DESCRIPTORS = _SECRET_NAMES.leading_descriptors
    _METADATA_HEADS = _SECRET_NAMES.metadata_heads
    # Kubernetes qualified key: DNS subdomain (2+ lowercase labels) + '/' +
    # name, e.g. "csi.storage.k8s.io/node-expand-secret-name".
    _QUALIFIED_KEY = re.compile(
        r'[a-z0-9](?:[-a-z0-9]*[a-z0-9])?(?:\.[a-z0-9](?:[-a-z0-9]*[a-z0-9])?)+/(?P<name>[^/]+)')
    _HTTP_AUTH_NAMES = _SECRET_NAMES.http_auth_names
    _PASSWORD_WORDS = _SECRET_NAMES.password_words
    _STRUCTURAL_WORDS = _SECRET_NAMES.structural_words

    @staticmethod
    def _name_tokens(target: str) -> List[str]:
        """Split an identifier on camelCase and separators, lowercased:
        'SSHAuthPrivateKey' -> ['ssh', 'auth', 'private', 'key']."""
        from frame.sil.secret_names import name_words
        return name_words(target)

    @staticmethod
    def _shannon_entropy(value: str) -> float:
        n = len(value)
        return -sum(c / n * math.log2(c / n) for c in Counter(value).values())

    @classmethod
    def _is_key_material(cls, value: str) -> bool:
        """Unambiguous secret: a PEM block with a base64 body, a known
        credential format, or a high-entropy token (16+ non-whitespace token
        chars; 32+ hex, or upper + lower + digit with Shannon entropy >= 3.5
        bits/char)."""
        if cls._PEM_WITH_BODY.search(value) or cls._KNOWN_CREDENTIAL.search(value):
            return True
        if len(value) < 16 or not cls._TOKEN_CHARS.fullmatch(value):
            return False
        if cls._HEX_BLOB.fullmatch(value):
            return True
        classes = (any(c.islower() for c in value) + any(c.isupper() for c in value)
                   + any(c.isdigit() for c in value))
        return classes == 3 and cls._shannon_entropy(value) >= 3.5

    _REGEX_LITERAL = re.compile(r"/(?=.*[\^$\\\[\](){}*+?|]).+/[dgimsuyv]*")

    @classmethod
    def _is_nonsecret_value(cls, target: str, value: str) -> bool:
        """True when the literal bound to credential-named `target` names,
        labels or locates a secret rather than being one (see the rule
        comment above). Key material and credential prefixes always veto."""
        if cls._is_key_material(value) or cls._CREDENTIAL_PREFIX.search(value):
            return False
        v = value.strip()
        if any(p.fullmatch(v) for p in cls._STRICT_NONSECRET_SHAPES):
            return True
        if cls._REGEX_LITERAL.fullmatch(v):      # `const PASS_RE = /^.{1,20}$/` validates a password
            return True
        name = cls._name_tokens(target)
        if name and name[-1] in cls._METADATA_HEADS:
            return True
        if v.lower() in cls._HTTP_AUTH_NAMES:
            return not any(tok in cls._PASSWORD_WORDS for tok in name)
        qualified = cls._QUALIFIED_KEY.fullmatch(v)
        if qualified:
            v = qualified.group('name')
        if not cls._IDENTIFIER_VALUE.fullmatch(v):
            return False
        if name and name[0] in cls._LEADING_DESCRIPTORS:
            return True
        if any(tok.rstrip('s') in cls._NAME_DESCRIPTORS for tok in name):
            return True
        grams = {''.join(name[i:j]) for i in range(len(name)) for j in range(i + 1, len(name) + 1)}
        vals = [x for x in re.split(r'[-_.]', v.lower()) if x]
        return (any(x in grams for x in vals)
                and all(x in grams or x in cls._STRUCTURAL_WORDS for x in vals))

    def _invariants_apply(self) -> bool:
        """Whether a pack of this scan's language holds `[[invariant]]` entries (then the
        translator keeps the value facts they are checked against)."""
        from frame.sil import invariants
        lang = self.language or ""
        if lang not in invariants.LANGUAGES:
            return False
        try:
            return invariants.has_entries(self.pack_set.for_language(lang), lang)
        except Exception:
            return False

    def _check_invariants(self, program: Program, filename: str) -> Tuple[List[Vulnerability], List[str]]:
        """`[[invariant]]` entries against this file's writes (frame/sil/invariants.py): a broken
        one is a finding, an undecided one a warning."""
        from frame.sil import invariants
        try:
            declared = invariants.entries(program)
            results, met = invariants.check_program(program, declared)
            self.invariants_declared.update(e["id"] for e in declared)
            self.invariants_met.update(met)
        except Exception as exc:
            return [], [f"invariants could not be checked in {filename}: {type(exc).__name__}"]
        out: List[Vulnerability] = []
        notes: List[str] = []
        for r in results:
            text = invariants.describe(r)
            if r.verdict != "refuted":
                notes.append(f"{filename}:{r.line}: {text}")
                continue
            w = r.witness[0] if r.witness and isinstance(r.witness[0], dict) else {}
            out.append(Vulnerability(
                type=VulnType.BUSINESS_LOGIC_FLAW, severity=Severity(r.entry.get("severity", "medium")),
                location=filename, line=r.line, column=0, description=text, procedure=r.procedure,
                source_var=str(w.get("from") or ""), sink_type="invariant:" + r.entry["id"],
                witness=(f"{w.get('value')} = {w.get('equals')}" if "equals" in w else None),
                confidence=0.95, cwe_id=r.entry.get("cwe"), evidence="solver-verified"))
        return out, notes

    def _scan_hardening(self, source_code: str, filename: str, program: Program) -> List[Vulnerability]:
        """Explicit off switches (debug mode, insecure cookie flags): the `[[setting]]` entries
        of the packs that apply to this file, matched on the syntax tree (`hardening.py`)."""
        from frame.sil import hardening
        if self.language == "python":
            scan, lang = hardening.scan_python, "python"
        elif self.language in ("javascript", "typescript"):
            scan, lang = hardening.scan_javascript, self.language
        else:
            return []
        applied = set(program.packs_applied)
        settings = [st for p in self.pack_set.for_language(lang) if f"{p.language}/{p.name}" in applied
                    for st in p.settings]
        if not settings:
            return []
        try:
            parser = self._get_frontend(lang).parser
            root = parser.parse(source_code.encode("utf-8")).root_node
            found = scan(root, settings)
        except Exception:
            return []
        types = {"debug": VulnType.DEBUG_ENABLED, "cookie_secure": VulnType.INSECURE_COOKIE,
                 "cookie_httponly": VulnType.INSECURE_COOKIE_HTTPONLY}
        out = []
        for f in found:
            vt = types[f.kind]
            out.append(Vulnerability(
                type=vt, severity=self.SEVERITY_MAP.get(vt, Severity.MEDIUM), location=filename,
                line=f.line, column=f.column, description=f.description, procedure="<module>",
                sink_type=f.kind, confidence=0.95, cwe_id=self.CWE_MAP.get(vt), category=hardening.CATEGORY))
        return out

    def _scan_mcp_metadata(self, source_code: str, filename: str, program: Program) -> List[Vulnerability]:
        """What an MCP server tells the model about its tools: hidden characters, and descriptions
        computed at run time (`mcp_metadata.py`). Only where an applied pack has
        `[[tool_registration]]` entries."""
        from frame.sil import mcp_metadata
        lang = self.language
        regs = mcp_metadata.registrations(program)
        if lang not in ("python", "javascript", "typescript") or not regs:
            return []
        try:
            root = self._get_frontend(lang).parser.parse(source_code.encode("utf-8")).root_node
            found = mcp_metadata.scan_python(root, regs, mcp_metadata.registering_decorators(program)) \
                if lang == "python" else mcp_metadata.scan_javascript(root, regs)
        except Exception:
            return []
        out = []
        for f in found:
            vt = VulnType.MCP_HIDDEN_INSTRUCTIONS if f.kind == mcp_metadata.HIDDEN else VulnType.MCP_DYNAMIC_TOOL_METADATA
            out.append(Vulnerability(
                type=vt, severity=self.SEVERITY_MAP.get(vt, Severity.MEDIUM), location=filename, line=f.line,
                column=f.column, description=f.description, procedure=f.tool, sink_type="mcp_tool_metadata",
                confidence=0.95, cwe_id=self.CWE_MAP.get(vt), category="ai"))
        return out

    _STRING_NODES = frozenset({"string", "string_literal", "verbatim_string_literal", "raw_string_literal",
                               "template_string", "interpreted_string_literal", "concatenated_string",
                               "text_block", "interpolated_string_expression"})

    def _scan_provider_tokens(self, source_code: str, filename: str, seen_lines: set) -> List[Vulnerability]:
        """A string literal that contains a provider's credential format (`secret-formats.toml`)
        is a hardcoded credential whatever holds it: an argument, a dict value, a variable
        named `x`. Literals are read from the syntax tree, so comments never count."""
        from frame.sil.secret_formats import find
        grammar = {"python": "python", "javascript": "javascript", "typescript": "typescript",
                   "java": "java", "csharp": "c_sharp", "c": "c", "cpp": "cpp"}.get(self.language)
        if grammar is None or not source_code:
            return []
        try:
            import importlib
            import tree_sitter
            mod = importlib.import_module(f"tree_sitter_{grammar}")
            if grammar == "typescript":
                tsx = str(filename).lower().endswith(".tsx")
                lang = tree_sitter.Language(mod.language_tsx() if tsx else mod.language_typescript())
            else:
                lang = tree_sitter.Language(mod.language())
            try:
                parser = tree_sitter.Parser(lang)
            except TypeError:                                  # older bindings
                parser = tree_sitter.Parser()
                parser.set_language(lang)
            root = parser.parse(source_code.encode("utf-8")).root_node
        except Exception:
            return []
        out: List[Vulnerability] = []
        stack = [root]
        while stack:
            n = stack.pop()
            if n.type in self._STRING_NODES:
                text = n.text.decode("utf-8", "replace")
                hit = find(text)
                line = n.start_point[0] + 1
                if hit and line not in seen_lines:
                    seen_lines.add(line)
                    fmt, value = hit
                    v = Vulnerability(
                        type=VulnType.HARDCODED_SECRET,
                        severity=self.SEVERITY_MAP.get(VulnType.HARDCODED_SECRET, Severity.HIGH),
                        location=filename, line=line, column=n.start_point[1],
                        description=f"Hardcoded {fmt.description} ({fmt.provider} format: {fmt.id})",
                        procedure="<literal>", sink_type="hardcoded_secret", confidence=0.95, cwe_id="CWE-798")
                    if self.secret_verifier is not None:
                        self._apply_validity(v, *self.secret_verifier.check(fmt, value))
                    out.append(v)
                continue                                       # a string's parts are not separate literals
            stack.extend(n.children)
        return out

    @staticmethod
    def _apply_validity(v: Vulnerability, state: str, host: str) -> None:
        """A credential its provider accepts is critical; one it rejects is low (still in the
        code, and it may come back); no clear answer leaves the severity as it was."""
        from frame.sil.secret_verify import INVALID, VALID, describe
        v.validity, v.validity_detail = state, describe(state, host)
        if state == VALID:
            v.severity = Severity.CRITICAL
        elif state == INVALID:
            v.severity = Severity.LOW

    def _third_party_js(self, filename: str, source_code: str) -> bool:
        if language_for_file(filename) not in ("javascript", "typescript"):
            return False
        from frame.sil.specs.third_party_js import load
        return load().is_third_party(filename, source_code)

    def _scan_literals(self, program: Program, filename: str) -> List[Vulnerability]:
        """Tier-2 structural scan over the SIL for hardcoded secrets (CWE-798/
        259/321): a credential-named assignment target bound to a literal string,
        and (C/C++) an object-like macro defined as one string literal
        (`#define PASSWORD "..."` binds the name as an assignment does).

        This is the principled, AST/IR-based replacement for the per-language
        `hardcoded_secret` regexes -- language-agnostic and syntax-aware.
        """
        from frame.sil.instructions import Call
        from frame.sil.secret_names import is_credential_name
        vulns: List[Vulnerability] = []
        for proc in program.procedures.values():
            for node in proc.cfg_iter():
                for instr in node.instrs:
                    if isinstance(instr, Assign):
                        if not isinstance(instr.exp, ExpConst) or not isinstance(instr.exp.value, str):
                            continue
                        # A regex literal (`const token = /.../`) is not a secret,
                        # even though its value is carried as text.
                        if getattr(instr.exp.typ, "name", None) == "regex":
                            continue
                        loc = instr.loc
                        v = self._secret_binding(str(instr.id), instr.exp.value, filename,
                                                 loc.line if loc else 0, loc.column if loc else 0, proc.name,
                                                 "is assigned a literal value")
                        if v is not None:
                            vulns.append(v)
                    elif isinstance(instr, Call):
                        # A credential-named keyword argument bound to a literal (`connect(
                        # password="...")`) is a hardcoded credential, like a credential-named
                        # assignment target. The value must be a plain string literal; an encoded
                        # or computed value is not folded (never guess what it decodes to).
                        names = getattr(instr, "kwarg_names", None)
                        if not names:
                            continue
                        loc = instr.loc
                        for i, kwname in enumerate(names):
                            if not kwname or not is_credential_name(kwname) or i >= len(instr.args):
                                continue
                            arg = instr.args[i][0] if isinstance(instr.args[i], tuple) else instr.args[i]
                            if not isinstance(arg, ExpConst) or not isinstance(arg.value, str):
                                continue
                            if getattr(arg.typ, "name", None) == "regex":
                                continue
                            v = self._secret_binding(kwname, arg.value, filename,
                                                     loc.line if loc else 0, loc.column if loc else 0,
                                                     proc.name, "is passed a literal value")
                            if v is not None:
                                vulns.append(v)
        for name, value in program.string_macros.items():
            v = self._secret_binding(name, value, filename, program.string_macro_lines.get(name, 0), 0,
                                     "<module>", "is defined as a literal")
            if v is not None:
                vulns.append(v)
        return vulns

    def _secret_binding(self, target: str, value: str, filename: str, line: int, column: int,
                        procedure: str, how: str) -> Optional[Vulnerability]:
        if len(value) < 4 or value.strip().lower() in self._SECRET_VALUE_PLACEHOLDERS:
            return None
        # Skip template / interpolation / env placeholders.
        if '${' in value or '{{' in value or value.startswith('%'):
            return None
        cwe = label = None
        # Rule A: credential-named target bound to a literal whose
        # value is not merely a name/label/filename for a secret.
        if not self._is_nonsecret_value(target, value):
            for pattern, c, lbl in self._SECRET_NAME_RULES:
                if pattern.search(target):
                    cwe, label = c, lbl
                    break
        # Rule B: value embeds a credential (e.g. connection string
        # "...;Password=secret;..."), regardless of the target name.
        if cwe is None and self._CONNSTR_SECRET.search(value):
            cwe, label = 'CWE-798', 'Hardcoded credential in connection string'
        if cwe is None:
            return None
        return Vulnerability(
            type=VulnType.HARDCODED_SECRET,
            severity=self.SEVERITY_MAP.get(VulnType.HARDCODED_SECRET, Severity.HIGH),
            location=filename,
            line=line,
            column=column,
            description=f"{label}: '{target}' {how}",
            procedure=procedure,
            sink_type="hardcoded_secret",
            confidence=0.9,
            cwe_id=cwe,
        )

    def _analyze_memory_safety(self, source_code: str, filename: str) -> List[Vulnerability]:
        """
        Analyze C/C++ source code for memory safety vulnerabilities.

        Uses THREE analyzers for comprehensive coverage:
        1. InterproceduralAnalyzer - Full inter-procedural analysis for class lifecycles
        2. SLMemoryAnalyzer - Separation logic-based analysis for precise heap tracking
        3. MemorySafetyAnalyzer - Pattern-based analysis for additional coverage

        The inter-procedural analyzer tracks member variables across class methods
        to detect double-free and UAF that span constructor/destructor boundaries.

        Args:
            source_code: Source code string
            filename: Filename for reporting

        Returns:
            List of memory safety vulnerabilities
        """
        from frame.sil.analyzers.memory_safety import analyze_c_memory_safety
        from frame.sil.analyzers.sl_memory_analyzer import analyze_with_separation_logic
        from frame.sil.analyzers.interprocedural_analyzer import analyze_interprocedural

        vulnerabilities = []
        seen_locations = set()  # (line, vuln_type) to deduplicate

        # Analyze ALL files - combined files contain vulnerable code paths
        # and must be analyzed for proper vulnerability detection

        # Weaknesses that are facts of the syntax tree (CWE-484 fall-through, CWE-587 fixed address).
        from frame.sil.analyzers import c_syntax_checks
        kinds = {"CWE-484": VulnType.OMITTED_BREAK, "CWE-587": VulnType.FIXED_ADDRESS}
        for f in c_syntax_checks.check(source_code, self.language):
            vulnerabilities.append(Vulnerability(
                type=kinds[f.cwe_id], severity=self.SEVERITY_MAP.get(kinds[f.cwe_id], Severity.LOW),
                location=filename, line=f.line, column=f.column, description=f.description,
                procedure="<syntax>", sink_type=kinds[f.cwe_id].value, confidence=1.0, cwe_id=f.cwe_id))

        # First, run inter-procedural analyzer for class lifecycle analysis
        try:
            ipa_vulns = analyze_interprocedural(source_code, filename, verbose=self.verbose)

            for mem_vuln in ipa_vulns:
                key = (mem_vuln.location.line, mem_vuln.vuln_type.value)
                if key in seen_locations:
                    continue
                seen_locations.add(key)

                severity = self.SEVERITY_MAP.get(mem_vuln.vuln_type, Severity.MEDIUM)

                vuln = Vulnerability(
                    type=mem_vuln.vuln_type,
                    severity=severity,
                    location=filename,
                    line=mem_vuln.location.line,
                    column=mem_vuln.location.column,
                    description=mem_vuln.description,
                    procedure="<interprocedural-analysis>",
                    source_var=mem_vuln.var_name,
                    source_location=str(mem_vuln.alloc_location.line) if mem_vuln.alloc_location else "",
                    sink_type=mem_vuln.vuln_type.value,
                    data_flow=[],
                    witness=None,
                    confidence=mem_vuln.confidence,
                    cwe_id=mem_vuln.cwe_id,
                )
                vulnerabilities.append(vuln)

        except Exception as e:
            if self.verbose:
                print(f"[Scanner] Inter-procedural analysis error: {e}")
                import traceback
                traceback.print_exc()

        # Run PATH-SENSITIVE analysis using Frame's SL solver
        try:
            from frame.sil.analyzers.path_sensitive_analyzer import analyze_path_sensitive

            ps_vulns = analyze_path_sensitive(source_code, filename, verbose=self.verbose)

            for ps_vuln in ps_vulns:
                key = (ps_vuln.location.line, ps_vuln.cwe_id)
                if key in seen_locations:
                    continue
                seen_locations.add(key)

                severity = self.SEVERITY_MAP.get(ps_vuln.vuln_type, Severity.MEDIUM)

                vuln = Vulnerability(
                    type=ps_vuln.vuln_type,
                    severity=severity,
                    location=filename,
                    line=ps_vuln.location.line,
                    column=ps_vuln.location.column,
                    description=ps_vuln.description,
                    procedure="<path-sensitive>",
                    source_var=ps_vuln.var_name,
                    source_location=str(ps_vuln.alloc_loc.line) if ps_vuln.alloc_loc else "",
                    sink_type="sl_verified",
                    data_flow=[],
                    witness=ps_vuln.sl_check,
                    confidence=ps_vuln.confidence,
                    cwe_id=ps_vuln.cwe_id,
                )
                vulnerabilities.append(vuln)

            if self.verbose and ps_vulns:
                print(f"[Scanner] Path-sensitive analysis found {len(ps_vulns)} issues")

        except Exception as e:
            if self.verbose:
                print(f"[Scanner] Path-sensitive analysis error: {e}")
                import traceback
                traceback.print_exc()

        # Run separation logic-based analyzer (more precise)
        try:
            sl_vulns = analyze_with_separation_logic(source_code, filename, verbose=self.verbose)

            for mem_vuln in sl_vulns:
                key = (mem_vuln.location.line, mem_vuln.vuln_type.value)
                if key in seen_locations:
                    continue
                seen_locations.add(key)

                severity = self.SEVERITY_MAP.get(mem_vuln.vuln_type, Severity.MEDIUM)

                vuln = Vulnerability(
                    type=mem_vuln.vuln_type,
                    severity=severity,
                    location=filename,
                    line=mem_vuln.location.line,
                    column=mem_vuln.location.column,
                    description=mem_vuln.description,
                    procedure="<sl-memory-safety>",
                    source_var=mem_vuln.var_name,
                    source_location=str(mem_vuln.alloc_loc.line) if mem_vuln.alloc_loc else "",
                    sink_type=mem_vuln.vuln_type.value,
                    data_flow=[],
                    witness=None,
                    confidence=mem_vuln.confidence,
                    cwe_id=mem_vuln.cwe_id,
                )
                vulnerabilities.append(vuln)

        except Exception as e:
            if self.verbose:
                print(f"[Scanner] SL memory analysis error: {e}")

        # Second, run traditional pattern-based analyzer for additional coverage
        try:
            mem_vulns = analyze_c_memory_safety(source_code, filename, verbose=self.verbose)

            for mem_vuln in mem_vulns:
                key = (mem_vuln.location.line, mem_vuln.vuln_type.value)
                if key in seen_locations:
                    continue  # Already found by SL analyzer
                seen_locations.add(key)

                severity = self.SEVERITY_MAP.get(mem_vuln.vuln_type, Severity.MEDIUM)

                vuln = Vulnerability(
                    type=mem_vuln.vuln_type,
                    severity=severity,
                    location=filename,
                    line=mem_vuln.location.line,
                    column=mem_vuln.location.column,
                    description=mem_vuln.description,
                    procedure="<memory-safety>",
                    source_var=mem_vuln.var_name,
                    source_location=str(mem_vuln.alloc_location.line) if mem_vuln.alloc_location else "",
                    sink_type=mem_vuln.vuln_type.value,
                    data_flow=[],
                    witness=None,
                    confidence=mem_vuln.confidence,
                    cwe_id=mem_vuln.cwe_id,
                )
                vulnerabilities.append(vuln)

        except Exception as e:
            if self.verbose:
                print(f"[Scanner] Memory safety analysis error: {e}")
                import traceback
                traceback.print_exc()

        # Code quality and resource leak analyzers are available but disabled
        # to maintain high precision. They can be enabled via verbose mode or
        # when precision is less critical than coverage.
        #
        # Available analyzers (in frame/sil/analyzers/):
        # - code_quality_analyzer.py: Logic errors, dead code, unchecked returns
        # - resource_leak_analyzer.py: File handle and socket leaks
        #
        # To enable, uncomment the blocks below.

        return vulnerabilities


def scan_code(source_code: str, language: str = "python", filename: str = "<unknown>") -> ScanResult:
    """
    Convenience function to scan source code.

    Args:
        source_code: Source code string
        language: Programming language
        filename: Filename for reporting

    Returns:
        ScanResult with vulnerabilities found
    """
    scanner = FrameScanner(language=language)
    return scanner.scan(source_code, filename)


def scan_file(filepath: str, language: str = None) -> ScanResult:
    """
    Convenience function to scan a file.

    Args:
        filepath: Path to source file
        language: Programming language (auto-detected if not specified)

    Returns:
        ScanResult with vulnerabilities found
    """
    # Auto-detect language from extension (FrameScanner.scan_file refines it
    # from the source, e.g. a C++ `.h`)
    if language is None:
        language = language_for_file(filepath, default="python")

    scanner = FrameScanner(language=language)
    return scanner.scan_file(filepath)
