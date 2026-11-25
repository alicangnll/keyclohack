#!/usr/bin/env python3
"""Generate static coverage reports for the generated CVE playbook corpus.

Reads reports/cve-matrix.json and every playbooks/<CVE>/playbook.yaml (plus the
sibling docker-compose.yml) and writes:

  reports/playbook-coverage.json  machine-readable per-CVE coverage records
  reports/playbook-coverage.md    human-readable summary + full coverage table
  reports/playbook-coverage.html  self-contained filterable report

The script is static and offline: it never starts Docker, never contacts a
target and never executes a playbook detection command.  It also re-checks the
parts of the playbook schema that matter for coverage and reports any invalid
row instead of silently trusting it.

Lab validation is deliberately conservative: every lab is "not yet validated"
unless research/cve/playbook-labs.md exists.  When it does, verdicts are read
from that document (line-level heuristics) and from harness result files under
research/cve/playbook-runs/; see docs/PLAYBOOK-COVERAGE.md.

Usage:
  python3 scripts/playbook-coverage.py            # write reports + summary
  python3 scripts/playbook-coverage.py --check    # fail if reports are stale
  python3 scripts/playbook-coverage.py --json     # print the JSON payload only
  python3 scripts/playbook-coverage.py --quiet    # print the summary only

Exit codes: 0 = success, 1 = static/coverage error or stale reports.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from collections import Counter
from pathlib import Path

import yaml

sys.dont_write_bytecode = True  # keep the repository free of __pycache__ artifacts

ROOT = Path(__file__).resolve().parent.parent
PLAYBOOKS_DIR = ROOT / "playbooks"
MATRIX_PATH = ROOT / "reports" / "cve-matrix.json"
REPORTS_DIR = ROOT / "reports"
JSON_PATH = REPORTS_DIR / "playbook-coverage.json"
MD_PATH = REPORTS_DIR / "playbook-coverage.md"
HTML_PATH = REPORTS_DIR / "playbook-coverage.html"
LAB_EVIDENCE_PATH = ROOT / "research" / "cve" / "playbook-labs.md"
RUNS_DIR = ROOT / "research" / "cve" / "playbook-runs"

SCHEMA_VERSION = 1
GENERATOR = "scripts/playbook-coverage.py"
VALIDATOR = "scripts/validate-playbooks.py"
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
CVE_ANY_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
SEVERITIES = ("critical", "high", "medium", "low", "info")
ACCESS_VALUES = ("unauth", "user", "admin", "unknown")
EXPECT_VALUES = ("finding", "no_finding", "manual")
ALLOWED_IMAGES = ("quay.io/keycloak/keycloak", "jboss/keycloak")
TOP_LEVEL_KEYS = (
    "schema_version",
    "cve",
    "title",
    "severity",
    "access",
    "reproducible",
    "version_basis",
    "docker",
    "requirements",
    "setup",
    "detection",
    "notes",
    "references",
)
DOCKER_KEYS = ("vulnerable", "patched", "compose_file")
SERVICE_KEYS = ("image", "version", "port", "env")
REQUIREMENT_KEYS = ("admin", "user", "self_registration", "notes")
DETECTION_KEYS = (
    "modules",
    "command",
    "vulnerable_expect",
    "patched_expect",
    "safe",
    "notes",
    "lab_verified",
)
FORBIDDEN_COMMAND_TOKENS = ("--self", "--unsafe", "--brute", "--show-evidence")
NON_REPRO_REASON_BUCKETS = (
    ("component", "Component/dependency-scoped advisory"),
    ("no_image_in_range", "No image tag inside the affected range"),
    ("no_patched_tag", "No published patched tag above the range"),
    ("range_unknown", "Advisory range unknown"),
    ("other", "Other / no pinned lab"),
)

COVERAGE_STATUS_ORDER = ("runnable", "runnable_manual", "not_reproducible", "invalid")
COVERAGE_STATUS_LABELS = {
    "runnable": "runnable",
    "runnable_manual": "runnable (manual)",
    "not_reproducible": "not reproducible",
    "invalid": "invalid",
}
LAB_STATUS_ORDER = ("verified", "failed", "blocked", "unknown", "not yet validated")
LAB_STATUS_LABELS = {
    "verified": "verified",
    "failed": "failed",
    "blocked": "blocked",
    "unknown": "unknown",
    "not yet validated": "not yet validated",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def repo_rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def cve_sort_key(cve: str):
    match = CVE_RE.match(cve)
    if not match:
        return (9999, 999999, cve)
    return (int(match.group(1)), int(match.group(2)), cve)


def version_key(version: str):
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)", str(version or ""))
    if not match:
        return (0, 0, 0)
    return tuple(int(part) for part in match.groups())


def version_family(version: str) -> str:
    key = version_key(version)
    if key == (0, 0, 0):
        return "unknown"
    major = key[0]
    if major >= 26:
        return "26.x"
    if major >= 17:
        return "17.x-25.x"
    if major >= 5:
        return "5.x-16.x"
    return "unknown"


def derive_modules(row: dict) -> "list[str]":
    """Derive the detection module list from the matrix module column."""
    raw = str(row.get("module") or "").strip()
    if raw in ("", "-", "\u2014"):
        return ["core-cve-database"]
    modules = []
    for piece in re.split(r"[+,]", raw):
        piece = re.sub(r"\s*\(version\)\s*$", "", piece.strip())
        if piece and piece not in modules:
            modules.append(piece)
    return modules or ["core-cve-database"]


def normalize_title(value) -> str:
    return " ".join(str(value or "").split())


def lab_status(value) -> str:
    text = str(value or "").strip().lower()
    if text in ("pass", "passed", "ok", "verified", "validated"):
        return "verified"
    if text in ("fail", "failed", "error"):
        return "failed"
    if text in ("blocked", "skip", "skipped", "not_run", "not run"):
        return "blocked"
    if text in ("manual", "unknown", "unverified"):
        return "unknown"
    return "not yet validated"


# ---------------------------------------------------------------------------
# Loading and validation
# ---------------------------------------------------------------------------


def load_matrix() -> "dict[str, dict]":
    if not MATRIX_PATH.exists():
        raise SystemExit("missing matrix: " + str(MATRIX_PATH))
    data = json.loads(read_text(MATRIX_PATH))
    rows = data.get("rows") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise SystemExit("reports/cve-matrix.json does not contain a rows list")
    matrix = {}
    for row in rows:
        cve = str(row.get("cve") or "").strip().upper()
        if not CVE_RE.match(cve):
            raise SystemExit("matrix contains invalid CVE id: " + repr(row.get("cve")))
        if cve in matrix:
            raise SystemExit("matrix contains duplicate CVE " + cve)
        matrix[cve] = row
    declared = data.get("count")
    if isinstance(declared, int) and declared != len(matrix):
        raise SystemExit("matrix count " + str(declared) + " != rows " + str(len(matrix)))
    return matrix


def read_yaml(path: Path):
    try:
        return yaml.safe_load(read_text(path)), None
    except yaml.YAMLError as exc:
        return None, "YAML parse error: " + str(exc)


class PlaybookValidation:
    """Independent, coverage-oriented static checks over one playbook."""

    def __init__(self, cve: str, data, compose_text: "str | None", row: dict) -> None:
        self.cve = cve
        self.data = data
        self.compose_text = compose_text
        self.row = row
        self.checks = 0
        self.errors: "list[str]" = []

    def check(self, condition, message: str) -> bool:
        self.checks += 1
        if not condition:
            self.errors.append(message)
        return bool(condition)

    def require_keys(self, mapping, expected, label: str) -> bool:
        self.checks += 1
        if not isinstance(mapping, dict):
            self.errors.append(label + ": expected a mapping")
            return False
        missing = set(expected) - set(mapping)
        extra = set(mapping) - set(expected)
        if missing:
            self.errors.append(label + ": missing keys " + ", ".join(sorted(missing)))
        if extra:
            self.errors.append(label + ": unexpected keys " + ", ".join(sorted(extra)))
        return not missing and not extra

    def run(self) -> None:
        data = self.data
        label = "playbook.yaml"
        if not isinstance(data, dict):
            self.check(False, label + ": not a YAML mapping")
            return
        self.require_keys(data, TOP_LEVEL_KEYS, label)
        self.check(data.get("schema_version") == 1, label + ": schema_version must be 1")
        self.check(data.get("cve") == self.cve, label + ": cve must match the folder name")
        self.check(isinstance(data.get("title"), str) and bool(data["title"].strip()), label + ": title must be a non-empty string")
        self.check(isinstance(data.get("version_basis"), str) and bool(data["version_basis"].strip()), label + ": version_basis must be a non-empty string")
        self.check(isinstance(data.get("notes"), str), label + ": notes must be a string")
        self.check(data.get("severity") in SEVERITIES, label + ": severity must be one of " + ", ".join(SEVERITIES))
        self.check(data.get("access") in ACCESS_VALUES, label + ": access must be one of " + ", ".join(ACCESS_VALUES))
        self.check(isinstance(data.get("reproducible"), bool), label + ": reproducible must be a boolean")
        self.check(data.get("title") == normalize_title(self.row.get("title")), label + ": title does not match the matrix")
        expected_severity = str(self.row.get("severity") or "info").lower()
        self.check(data.get("severity") == (expected_severity if expected_severity in SEVERITIES else "info"), label + ": severity does not match the matrix")
        self.check(data.get("access") == str(self.row.get("auth") or "unknown"), label + ": access does not match the matrix auth column")

        docker = data.get("docker")
        if self.require_keys(docker, DOCKER_KEYS, label + " docker"):
            self.check(docker.get("compose_file") == "docker-compose.yml", label + ": docker.compose_file must be docker-compose.yml")
            for name, port in (("vulnerable", 8080), ("patched", 8081)):
                service = docker.get(name)
                if not self.require_keys(service, SERVICE_KEYS, label + " docker." + name):
                    continue
                self.check(service.get("port") == port, label + ": docker." + name + ".port must be " + str(port))
                self.check(isinstance(service.get("image"), str), label + ": docker." + name + ".image must be a string")
                self.check(isinstance(service.get("version"), str), label + ": docker." + name + ".version must be a string")
                self.check(isinstance(service.get("env"), dict), label + ": docker." + name + ".env must be a mapping")
            self.validate_compose(docker)
            if data.get("reproducible") is True:
                vulnerable = docker.get("vulnerable") or {}
                patched = docker.get("patched") or {}
                self.check(vulnerable.get("image") in ALLOWED_IMAGES, label + ": unexpected vulnerable image repository")
                self.check(patched.get("image") in ALLOWED_IMAGES, label + ": unexpected patched image repository")
                self.check(vulnerable.get("version") not in (None, "", "n/a"), label + ": reproducible vulnerable version must not be n/a")
                self.check(patched.get("version") not in (None, "", "n/a"), label + ": reproducible patched version must not be n/a")
                self.check(version_key(vulnerable.get("version")) < version_key(patched.get("version")), label + ": patched version must be newer than the vulnerable version")

        requirements = data.get("requirements")
        if self.require_keys(requirements, REQUIREMENT_KEYS, label + " requirements"):
            for name in ("admin", "user", "self_registration"):
                self.check(isinstance(requirements.get(name), bool), label + ": requirements." + name + " must be a boolean")
            self.check(requirements.get("admin") == (data.get("access") == "admin"), label + ": requirements.admin must match access=admin")
            self.check(requirements.get("user") == (data.get("access") == "user"), label + ": requirements.user must match access=user")
            self.check(isinstance(requirements.get("notes"), str) and bool(requirements["notes"].strip()), label + ": requirements.notes must be non-empty")

        setup = data.get("setup")
        self.check(isinstance(setup, list) and bool(setup), label + ": setup must be a non-empty list")
        if isinstance(setup, list):
            self.check(all(isinstance(step, str) and bool(step.strip()) for step in setup), label + ": setup steps must be non-empty strings")

        detection = data.get("detection")
        if self.require_keys(detection, DETECTION_KEYS, label + " detection"):
            modules = detection.get("modules")
            self.check(isinstance(modules, list) and bool(modules), label + ": detection.modules must be a non-empty list")
            self.check(modules == derive_modules(self.row), label + ": detection.modules do not match the matrix module column")
            self.check(detection.get("vulnerable_expect") in EXPECT_VALUES, label + ": invalid vulnerable_expect")
            self.check(detection.get("patched_expect") in EXPECT_VALUES, label + ": invalid patched_expect")
            self.check(detection.get("safe") is True, label + ": detection.safe must be true")
            self.check(isinstance(detection.get("notes"), str) and bool(detection["notes"].strip()), label + ": detection.notes must be non-empty")
            self.check(isinstance(detection.get("command"), str) and bool(str(detection.get("command")).strip()), label + ": detection.command must be non-empty")
            self.check(isinstance(detection.get("lab_verified"), bool), label + ": detection.lab_verified must be a boolean")
            self.check(detection.get("lab_verified") == bool(self.row.get("lab_verified")), label + ": detection.lab_verified does not match the matrix")
            self.validate_command(detection)

        references = data.get("references")
        self.check(isinstance(references, list) and bool(references), label + ": references must be a non-empty list")
        if isinstance(references, list):
            self.check(all(isinstance(ref, str) and ref.startswith("http") for ref in references), label + ": references must be URL strings")

    def validate_command(self, detection: dict) -> None:
        command = str(detection.get("command") or "")
        access = self.data.get("access")
        label = "detection.command"
        if not command:
            return
        self.check(command.startswith("./bin/keyclohack "), label + ": must invoke ./bin/keyclohack")
        self.check("<target>" in command, label + ": must use the <target> placeholder")
        self.check("\n" not in command and "\r" not in command, label + ": must be a single line")
        self.check(not any(token in command for token in FORBIDDEN_COMMAND_TOKENS), label + ": must not use state-changing/exploit flags")
        self.check(not re.search(r"https?://", command), label + ": must not embed a target URL (use <target>)")
        has_admin_user = "--admin-user" in command
        has_admin_password = "--admin-password" in command
        self.check(has_admin_user == has_admin_password, label + ": --admin-user and --admin-password must be paired")
        self.check(
            not has_admin_user or " --admin-user admin --admin-password admin" in command,
            label + ": admin flags must use the disposable lab bootstrap pair admin/admin (lab-only)",
        )
        if bool(self.row.get("in_db")):
            self.check(command.startswith("./bin/keyclohack cve " + self.cve + " "), label + ": in-db rows must use the single-CVE runner")
            self.check("--json" in command, label + ": single-CVE command must pass --json")
        else:
            self.check(command.startswith("./bin/keyclohack scan "), label + ": rows outside the advisory DB must use scan")
            self.check("--modules core-cve-database" in command, label + ": scan fallback must select core-cve-database")

    def validate_compose(self, docker: dict) -> None:
        label = "docker-compose.yml"
        if self.compose_text is None:
            self.check(False, label + ": missing")
            return
        try:
            compose = yaml.safe_load(self.compose_text)
        except yaml.YAMLError as exc:
            self.check(False, label + ": YAML parse error: " + str(exc))
            return
        if not self.check(isinstance(compose, dict), label + ": not a YAML mapping"):
            return
        reproducible = self.data.get("reproducible") is True
        if not reproducible:
            self.check(compose.get("services") == {}, label + ": non-reproducible compose must define no services")
            self.check(compose.get("x-non-reproducible") is True, label + ": non-reproducible compose must set x-non-reproducible: true")
            self.check("NON-REPRODUCIBLE" in self.compose_text, label + ": non-reproducible compose must carry a clear marker comment")
            return
        services = compose.get("services")
        if not self.check(isinstance(services, dict) and set(services) == {"vulnerable", "patched"}, label + ": compose must define exactly vulnerable and patched services"):
            return
        for name, host_port in (("vulnerable", 8080), ("patched", 8081)):
            service = services.get(name) or {}
            playbook_service = docker.get(name) or {}
            expected_image = str(playbook_service.get("image")) + ":" + str(playbook_service.get("version"))
            self.check(service.get("image") == expected_image, label + ": " + name + " image must equal playbook image:version (" + expected_image + ")")
            self.check(service.get("ports") == [str(host_port) + ":8080"], label + ": " + name + " ports must map host " + str(host_port) + " to 8080")
            self.check(service.get("environment") == (playbook_service.get("env") or {}), label + ": " + name + " environment must match the playbook env map")
            self.check("build" not in service, label + ": " + name + " must be a prebuilt image (no build)")
            if version_key(str(playbook_service.get("version"))) >= (17, 0, 0):
                self.check(service.get("command") == "start-dev", label + ": modern images must start with start-dev")
            else:
                self.check("command" not in service, label + ": legacy WildFly images must not use a start-dev command")


def reason_bucket(reason: str) -> str:
    lower = " ".join(str(reason or "").lower().split())
    if any(word in lower for word in ("component", "dependency", "bundled")):
        return "component"
    if "falls inside the affected range" in lower or "inside the affected range" in lower:
        return "no_image_in_range"
    if "above the affected upper bound" in lower or "patched negative control" in lower:
        return "no_patched_tag"
    if "no keycloak-server version range" in lower or "range unknown" in lower:
        return "range_unknown"
    return "other"


def shorten_text(value, limit: int = 300) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def extract_lab_verdict(data: dict) -> dict:
    """Normalize the verdict shapes used by harness and lab-validation evidence."""
    raw = data.get("verdict")
    status_value = None
    expectation = None
    reasons = []
    vulnerable = ""
    patched = ""
    lab_started = data.get("lab_started")
    if isinstance(raw, dict):
        status_value = raw.get("status") or raw.get("result") or raw.get("verdict")
        if raw.get("playbook_expectation_met") is not None:
            expectation = raw.get("playbook_expectation_met")
        reasons = [" ".join(str(reason).split()) for reason in (raw.get("reasons") or []) if str(reason).strip()]
        vulnerable = str(raw.get("vulnerable_observed") or "")
        patched = str(raw.get("patched_observed") or "")
        if lab_started is None:
            lab_started = raw.get("lab_started")
    else:
        status_value = raw or data.get("status") or data.get("result")
        if data.get("playbook_expectation_met") is not None:
            expectation = data.get("playbook_expectation_met")
        reasons = [" ".join(str(reason).split()) for reason in (data.get("reasons") or []) if str(reason).strip()]
    status = lab_status(status_value)
    note = reasons[0] if reasons else ""
    if not note and data.get("verdict_reason"):
        note = str(data.get("verdict_reason"))
    if not note and (vulnerable or patched):
        parts = []
        if vulnerable:
            parts.append("vulnerable: " + vulnerable)
        if patched:
            parts.append("patched: " + patched)
        note = "; ".join(parts)
    return {
        "status": status,
        "expectation_met": expectation if isinstance(expectation, bool) else None,
        "reasons": [shorten_text(reason, 400) for reason in reasons[:3]],
        "note": shorten_text(note, 400),
        "vulnerable_observed": shorten_text(vulnerable, 200),
        "patched_observed": shorten_text(patched, 200),
        "lab_started": lab_started if isinstance(lab_started, bool) else None,
    }


def load_lab_validation(cves: "set[str]") -> "tuple[dict, dict]":
    """Return (per-CVE validation, evidence metadata).

    Labs stay "not yet validated" unless research/cve/playbook-labs.md exists.
    When it exists, verdicts are read from research/cve/playbook-runs/ evidence
    files first (per-CVE lab evidence, then the summary file) and finally from
    conservative line-level markers in the document itself.
    """
    metadata = {
        "evidence_document": None,
        "evidence_document_exists": False,
        "run_result_files": 0,
        "run_result_file_names": [],
        "summary_file": None,
        "cve_evidence_files": 0,
    }
    validations = {}
    runs = []
    if RUNS_DIR.exists():
        runs = sorted(child for child in RUNS_DIR.glob("*.json") if child.is_file())
        metadata["run_result_files"] = len(runs)
        metadata["run_result_file_names"] = [child.name for child in runs]
    if not LAB_EVIDENCE_PATH.exists():
        return validations, metadata
    metadata["evidence_document"] = repo_rel(LAB_EVIDENCE_PATH)
    metadata["evidence_document_exists"] = True

    parsed = {}
    for child in runs:
        try:
            data = json.loads(read_text(child))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            parsed[child] = data

    # 1) Per-CVE evidence files (strongest).  Both our harness (<CVE>.json) and
    #    the lab-validation task (lab-<CVE>.json) are accepted.
    for child, data in parsed.items():
        if "summary" in child.stem.lower():
            continue
        cve = str(data.get("cve") or "").strip().upper()
        if not cve:
            match = CVE_ANY_RE.search(child.stem)
            cve = match.group(0).upper() if match else ""
        if cve not in cves:
            continue
        verdict = extract_lab_verdict(data)
        if verdict["status"] == "not yet validated":
            continue
        playbook_info = data.get("playbook") if isinstance(data.get("playbook"), dict) else {}
        evidence_command = str(
            playbook_info.get("detection_command_template") or playbook_info.get("detection_command") or ""
        )
        metadata["cve_evidence_files"] += 1
        validations[cve] = {
            "status": verdict["status"],
            "source": repo_rel(child),
            "kind": "harness" if CVE_RE.match(child.stem) else "lab-evidence",
            "evidence_command_template": evidence_command,
            "expectation_met": verdict["expectation_met"],
            "note": verdict["note"],
            "reasons": verdict["reasons"],
            "vulnerable_observed": verdict["vulnerable_observed"],
            "patched_observed": verdict["patched_observed"],
            "lab_started": verdict["lab_started"],
        }

    # 2) Aggregated lab-validation summary file: fills any CVEs not covered by a
    #    per-CVE evidence file.  Schema v1 stored the mapping at "cves"; schema
    #    v2 stores the current verdicts at "current_state.per_cve" (with the
    #    original baseline under "baseline_pre_fix", which must never be used
    #    for current coverage).
    for child, data in parsed.items():
        if "summary" not in child.stem.lower():
            continue
        entries = data.get("cves")
        if not isinstance(entries, dict):
            current_state = data.get("current_state")
            entries = current_state.get("per_cve") if isinstance(current_state, dict) else None
        if not isinstance(entries, dict):
            continue
        metadata["summary_file"] = repo_rel(child)
        metadata["summary_schema_version"] = data.get("schema_version")
        for cve_key, info in entries.items():
            cve = str(cve_key or "").strip().upper()
            if cve not in cves or cve in validations or not isinstance(info, dict):
                continue
            verdict = extract_lab_verdict(info)
            if verdict["status"] == "not yet validated":
                continue
            note = verdict["note"] or str(info.get("reason") or "") or str(info.get("note") or "")
            validations[cve] = {
                "status": verdict["status"],
                "source": repo_rel(child),
                "kind": "lab-summary",
                "expectation_met": verdict["expectation_met"],
                "note": shorten_text(note, 400),
                "reasons": verdict["reasons"],
                "vulnerable_observed": verdict["vulnerable_observed"],
                "patched_observed": verdict["patched_observed"],
                "lab_started": verdict["lab_started"] if verdict["lab_started"] is not None else info.get("lab_started"),
                "stale_hint": str(info.get("evidence_status") or "").lower() == "stale",
            }

    # 3) Markdown lab evidence document: conservative line-level heuristic,
    #    only for CVEs not already resolved by structured evidence.
    try:
        lines = read_text(LAB_EVIDENCE_PATH).splitlines()
    except OSError:
        lines = []
    for line in lines:
        for match in CVE_ANY_RE.finditer(line):
            cve = match.group(0).upper()
            if cve not in cves or cve in validations:
                continue
            lower = line.lower()
            if re.search(r"\b(blocked|not run|not executed)\b", lower):
                status = "blocked"
            elif re.search(r"\b(fail|failed|failure)\b", lower):
                status = "failed"
            elif re.search(r"\b(pass|passed|validated|verified)\b", lower):
                status = "verified"
            else:
                continue
            validations[cve] = {
                "status": status,
                "source": repo_rel(LAB_EVIDENCE_PATH),
                "kind": "document",
                "expectation_met": None,
                "note": shorten_text(line, 300),
                "reasons": [],
                "vulnerable_observed": "",
                "patched_observed": "",
                "lab_started": None,
            }
    return validations, metadata


def build_record(cve: str, row: dict, folder: Path) -> "tuple[dict, int, list]":
    playbook_path = folder / "playbook.yaml"
    compose_path = folder / "docker-compose.yml"
    data, playbook_error = (None, "playbook.yaml missing")
    if playbook_path.exists():
        data, playbook_error = read_yaml(playbook_path)
    compose_text, compose_error = (None, "docker-compose.yml missing")
    if compose_path.exists():
        compose_text = read_text(compose_path)
        compose_error = None
    checks = 0
    errors = []
    if playbook_error:
        errors.append("playbook.yaml: " + playbook_error)
    if compose_error:
        errors.append("docker-compose.yml: " + compose_error)
    if isinstance(data, dict):
        validator = PlaybookValidation(cve, data, compose_text, row)
        validator.run()
        checks += validator.checks
        errors.extend(validator.errors)
    docker = data.get("docker") if isinstance(data, dict) else None
    detection = data.get("detection") if isinstance(data, dict) else None
    requirements = data.get("requirements") if isinstance(data, dict) else None
    reproducible = bool(data.get("reproducible")) if isinstance(data, dict) else False
    docker = docker if isinstance(docker, dict) else {}
    detection = detection if isinstance(detection, dict) else {}
    requirements = requirements if isinstance(requirements, dict) else {}
    raw_reason = ""
    if not reproducible:
        raw_reason = str(data.get("version_basis") or "") if isinstance(data, dict) else ""
        if compose_text:
            try:
                compose = yaml.safe_load(compose_text)
                if isinstance(compose, dict) and compose.get("x-non-reproducible-reason"):
                    raw_reason = str(compose["x-non-reproducible-reason"])
            except yaml.YAMLError:
                pass
    modules = []
    if isinstance(detection.get("modules"), list):
        modules = [str(module) for module in detection["modules"]]
    active_modules = [module for module in modules if module != "core-cve-database"]
    command = str(detection.get("command") or "")
    if errors:
        status = "invalid"
    elif not reproducible:
        status = "not_reproducible"
    elif detection.get("vulnerable_expect") == "manual":
        status = "runnable_manual"
    else:
        status = "runnable"
    record = {
        "cve": cve,
        "title": normalize_title(row.get("title")),
        "severity": str(data.get("severity") or row.get("severity") or "info") if isinstance(data, dict) else str(row.get("severity") or "info"),
        "access": str(data.get("access") or row.get("auth") or "unknown") if isinstance(data, dict) else str(row.get("auth") or "unknown"),
        "matrix": {
            "category": row.get("category"),
            "cvss": row.get("cvss"),
            "in_db": bool(row.get("in_db")),
            "db_effective": bool(row.get("db_effective")),
            "dedicated": bool(row.get("dedicated")),
            "lab_verified": bool(row.get("lab_verified")),
            "module": row.get("module"),
            "affected": row.get("range_display") or row.get("affected"),
        },
        "playbook": {
            "exists": playbook_path.exists(),
            "parse_error": playbook_error,
            "compose_exists": compose_path.exists(),
            "compose_error": compose_error,
            "schema_version": data.get("schema_version") if isinstance(data, dict) else None,
        },
        "reproducible": reproducible,
        "version_basis": str(data.get("version_basis") or "") if isinstance(data, dict) else "",
        "non_reproducible_reason": raw_reason if not reproducible else None,
        "non_reproducible_bucket": reason_bucket(raw_reason) if not reproducible else None,
        "docker": {
            "compose_file": docker.get("compose_file"),
            "vulnerable": {
                "image": (docker.get("vulnerable") or {}).get("image"),
                "version": (docker.get("vulnerable") or {}).get("version"),
                "port": (docker.get("vulnerable") or {}).get("port"),
            },
            "patched": {
                "image": (docker.get("patched") or {}).get("image"),
                "version": (docker.get("patched") or {}).get("version"),
                "port": (docker.get("patched") or {}).get("port"),
            },
        },
        "requirements": {
            "admin": bool(requirements.get("admin")),
            "user": bool(requirements.get("user")),
            "self_registration": bool(requirements.get("self_registration")),
            "notes": requirements.get("notes"),
        },
        "detection": {
            "modules": modules,
            "active_check_modules": active_modules,
            "command": command,
            "vulnerable_expect": detection.get("vulnerable_expect"),
            "patched_expect": detection.get("patched_expect"),
            "safe": detection.get("safe") is True,
            "lab_verified": bool(detection.get("lab_verified")),
            "notes": detection.get("notes"),
        },
        "coverage": {
            "status": status,
            "runnable": reproducible and bool(command),
            "runnable_command": command if reproducible and command else None,
            "active_check": bool(active_modules),
            "negative_control": detection.get("patched_expect") == "no_finding",
            "automated_vulnerable_expectation": detection.get("vulnerable_expect") == "finding",
            "lab_validation": "not yet validated",
            "lab_validation_source": None,
            "lab_validation_detail": None,
            "lab_validation_stale": None,
            "validation_errors": errors,
        },
    }
    return record, checks, errors


def count_access(records, predicate) -> "dict[str, int]":
    counts = Counter(record["access"] for record in records if predicate(record))
    order = {value: index for index, value in enumerate(ACCESS_VALUES)}
    return dict(sorted(counts.items(), key=lambda item: order.get(item[0], 99)))


def build_access_breakdown(records: "list[dict]") -> dict:
    return {
        "overall": count_access(records, lambda record: True),
        "reproducible": count_access(records, lambda record: record["reproducible"]),
        "non_reproducible": count_access(records, lambda record: not record["reproducible"]),
        "active_checks": count_access(records, lambda record: record["coverage"]["active_check"]),
        "runnable_active_checks": count_access(
            records, lambda record: record["coverage"]["active_check"] and record["coverage"]["runnable"]
        ),
    }


def build_severity_breakdown(records: "list[dict]") -> dict:
    overall = Counter(record["severity"] for record in records)
    reproducible = Counter(record["severity"] for record in records if record["reproducible"])
    return {
        "overall": {value: overall.get(value, 0) for value in SEVERITIES},
        "reproducible": {value: reproducible.get(value, 0) for value in SEVERITIES},
    }


def build_corpus_digest(playbook_paths: "list[Path]") -> str:
    digest = hashlib.sha256()
    for path in sorted(playbook_paths):
        digest.update(str(path.relative_to(ROOT)).encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256_text(read_text(path)).encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


def build_reports() -> "tuple[dict, list[dict], int]":
    matrix = load_matrix()
    folders = {}
    if PLAYBOOKS_DIR.exists():
        for child in sorted(PLAYBOOKS_DIR.iterdir()):
            if child.is_dir() and CVE_RE.match(child.name):
                folders[child.name] = child
    other_dirs = []
    if PLAYBOOKS_DIR.exists():
        other_dirs = sorted(child.name for child in PLAYBOOKS_DIR.iterdir() if child.is_dir() and not CVE_RE.match(child.name))

    errors = []
    if set(folders) != set(matrix):
        missing = sorted(set(matrix) - set(folders), key=cve_sort_key)
        extra = sorted(set(folders) - set(matrix), key=cve_sort_key)
        if missing:
            errors.append("missing playbook folders for " + str(len(missing)) + " matrix CVEs: " + ", ".join(missing[:5]))
        if extra:
            errors.append("playbook folders without a matrix row: " + ", ".join(extra[:5]))
    if other_dirs:
        errors.append("unexpected directories under playbooks/: " + ", ".join(other_dirs[:5]))

    records = []
    total_checks = 0
    all_errors = list(errors)
    for cve in sorted(matrix, key=cve_sort_key):
        folder = folders.get(cve, PLAYBOOKS_DIR / cve)
        record, checks, record_errors = build_record(cve, matrix[cve], folder)
        total_checks += checks
        all_errors.extend(record_errors)
        records.append(record)

    validations, lab_metadata = load_lab_validation(set(matrix))
    for record in records:
        validation = validations.get(record["cve"])
        if validation:
            record["coverage"]["lab_validation"] = validation["status"]
            record["coverage"]["lab_validation_source"] = validation["source"]
            evidence_template = str(validation.get("evidence_command_template") or "").strip()
            current_command = str(record["detection"].get("command") or "").strip()
            if evidence_template and current_command:
                stale = evidence_template != current_command
            else:
                stale = bool(validation.get("stale_hint"))
            record["coverage"]["lab_validation_stale"] = stale
            record["coverage"]["lab_validation_detail"] = {
                key: validation.get(key)
                for key in (
                    "kind",
                    "expectation_met",
                    "note",
                    "reasons",
                    "vulnerable_observed",
                    "patched_observed",
                    "lab_started",
                )
            }

    status_counts = Counter(record["coverage"]["status"] for record in records)
    non_repro = [record for record in records if not record["reproducible"]]
    repro = [record for record in records if record["reproducible"]]
    dedicated = [record for record in records if record["coverage"]["active_check"]]
    runnable_dedicated = [record for record in dedicated if record["coverage"]["runnable"]]
    finding = [record for record in records if record["detection"]["vulnerable_expect"] == "finding"]
    manual_vuln = [record for record in records if record["detection"]["vulnerable_expect"] == "manual"]
    negative = [record for record in records if record["coverage"]["negative_control"]]
    manual_patched = [record for record in records if record["detection"]["patched_expect"] == "manual"]

    # Gap groups ---------------------------------------------------------
    reason_groups: "dict[str, list[str]]" = {}
    reason_raw: "dict[str, str]" = {}
    for record in non_repro:
        bucket = record["non_reproducible_bucket"] or "other"
        reason_groups.setdefault(bucket, []).append(record["cve"])
        reason_raw.setdefault(bucket, record.get("non_reproducible_reason") or "")
    non_repro_by_reason = []
    bucket_order = [bucket for bucket, _label in NON_REPRO_REASON_BUCKETS]
    labels = dict(NON_REPRO_REASON_BUCKETS)
    for bucket in bucket_order:
        if bucket not in reason_groups:
            continue
        non_repro_by_reason.append(
            {
                "bucket": bucket,
                "label": labels[bucket],
                "count": len(reason_groups[bucket]),
                "cves": sorted(reason_groups[bucket], key=cve_sort_key),
                "example_reason": reason_raw.get(bucket, ""),
            }
        )

    missing_folders = sorted(set(matrix) - set(folders), key=cve_sort_key)
    invalid = [record for record in records if record["coverage"]["status"] == "invalid"]
    no_dedicated = [record for record in records if not record["coverage"]["active_check"]]
    not_validated = [record for record in repro if record["coverage"]["lab_validation"] == "not yet validated"]
    no_negative = [record for record in records if not record["coverage"]["negative_control"]]
    reproducible_no_range = [
        record for record in repro if not record["matrix"]["db_effective"] and not record["coverage"]["active_check"]
    ]
    lab_verified_declared = [record for record in records if record["detection"]["lab_verified"]]
    lab_validated = [record for record in records if record["coverage"]["lab_validation"] == "verified"]
    lab_failed = [record for record in records if record["coverage"]["lab_validation"] == "failed"]
    lab_blocked = [record for record in records if record["coverage"]["lab_validation"] == "blocked"]
    if lab_metadata["evidence_document_exists"]:
        lab_validation_status = (
            str(len(lab_validated)) + " verified, " + str(len(lab_failed)) + " failed, " + str(len(lab_blocked)) + " blocked"
        )
    else:
        lab_validation_status = "not yet validated"
    lab_gap_cves = sorted((record["cve"] for record in not_validated), key=cve_sort_key)

    playbook_yaml_paths = sorted((PLAYBOOKS_DIR / cve / "playbook.yaml") for cve in folders)
    compose_paths = sorted((PLAYBOOKS_DIR / cve / "docker-compose.yml") for cve in folders)
    digest = build_corpus_digest([path for path in playbook_yaml_paths + compose_paths if path.exists()])
    matrix_digest = sha256_text(read_text(MATRIX_PATH))

    summary = {
        "matrix_cves": len(matrix),
        "playbook_folders": len(folders),
        "playbooks_found": sum(1 for record in records if record["playbook"]["exists"]),
        "compose_files_found": sum(1 for record in records if record["playbook"]["compose_exists"]),
        "reproducible_labs": len(repro),
        "non_reproducible_labs": len(non_repro),
        "dedicated_check_rows": len(dedicated),
        "runnable_active_checks": len(runnable_dedicated),
        "detection_commands": sum(1 for record in records if record["detection"]["command"]),
        "runnable_commands": sum(1 for record in records if record["coverage"]["runnable"]),
        "automated_vulnerable_expectations": len(finding),
        "manual_vulnerable_expectations": len(manual_vuln),
        "clean_negative_controls": len(negative),
        "manual_patched_expectations": len(manual_patched),
        "lab_verified_declared": len(lab_verified_declared),
        "lab_validated": len(lab_validated),
        "lab_failed": len(lab_failed),
        "lab_blocked": len(lab_blocked),
        "lab_validation_stale": sum(1 for record in records if record["coverage"].get("lab_validation_stale")),
        "lab_validation_status": lab_validation_status,
        "static_checks": total_checks,
        "static_errors": len(all_errors),
        "invalid_playbooks": len(invalid),
        "coverage_status": {status: status_counts.get(status, 0) for status in COVERAGE_STATUS_ORDER},
    }

    image_families = Counter(version_family(record["docker"]["vulnerable"]["version"]) for record in repro)
    version_pins = {
        "distinct_vulnerable_versions": len({record["docker"]["vulnerable"]["version"] for record in repro if record["docker"]["vulnerable"]["version"]}),
        "distinct_patched_versions": len({record["docker"]["patched"]["version"] for record in repro if record["docker"]["patched"]["version"]}),
        "vulnerable_image": "quay.io/keycloak/keycloak",
    }

    gaps = {
        "missing_playbooks": {"count": len(missing_folders), "cves": missing_folders},
        "invalid_playbooks": {
            "count": len(invalid),
            "cves": sorted((record["cve"] for record in invalid), key=cve_sort_key),
        },
        "non_reproducible_labs": {
            "count": len(non_repro),
            "cves": sorted((record["cve"] for record in non_repro), key=cve_sort_key),
            "by_reason": non_repro_by_reason,
        },
        "no_dedicated_check": {
            "count": len(no_dedicated),
            "cves": sorted((record["cve"] for record in no_dedicated), key=cve_sort_key),
        },
        "dedicated_but_not_runnable": {
            "count": len(dedicated) - len(runnable_dedicated),
            "cves": sorted(
                (record["cve"] for record in dedicated if not record["coverage"]["runnable"]), key=cve_sort_key
            ),
        },
        "manual_vulnerable_expectation": {
            "count": len(manual_vuln),
            "cves": sorted((record["cve"] for record in manual_vuln), key=cve_sort_key),
        },
        "no_clean_negative_control": {
            "count": len(no_negative),
            "cves": sorted((record["cve"] for record in no_negative), key=cve_sort_key),
        },
        "reproducible_without_version_range": {
            "count": len(reproducible_no_range),
            "cves": sorted((record["cve"] for record in reproducible_no_range), key=cve_sort_key),
        },
        "labs_not_validated": {
            "count": len(not_validated),
            "cves": lab_gap_cves,
        },
        "failed_or_blocked_labs": {
            "count": len(lab_failed) + len(lab_blocked),
            "cves": sorted((record["cve"] for record in lab_failed + lab_blocked), key=cve_sort_key),
        },
    }

    lab_results = []
    for record in records:
        status = record["coverage"]["lab_validation"]
        if status not in ("verified", "failed", "blocked"):
            continue
        detail = record["coverage"].get("lab_validation_detail") or {}
        lab_results.append(
            {
                "cve": record["cve"],
                "status": status,
                "evidence": record["coverage"]["lab_validation_source"],
                "kind": detail.get("kind"),
                "expectation_met": detail.get("expectation_met"),
                "note": detail.get("note"),
                "reasons": detail.get("reasons") or [],
                "vulnerable_observed": detail.get("vulnerable_observed"),
                "patched_observed": detail.get("patched_observed"),
                "stale": bool(record["coverage"].get("lab_validation_stale")),
            }
        )
    lab_results.sort(key=lambda item: cve_sort_key(item["cve"]))

    payload = {
        "schema_version": SCHEMA_VERSION,
        "generator": GENERATOR,
        "source_of_truth": "reports/cve-matrix.json",
        "inputs": {
            "matrix_sha256": matrix_digest,
            "playbook_corpus_sha256": digest,
            "playbook_yaml_files": len(playbook_yaml_paths),
            "compose_files": len(compose_paths),
            "lab_evidence_document": lab_metadata["evidence_document"],
            "lab_evidence_document_exists": lab_metadata["evidence_document_exists"],
            "harness_result_files": lab_metadata["run_result_files"],
            "harness_result_file_names": lab_metadata["run_result_file_names"],
            "cve_evidence_files": lab_metadata.get("cve_evidence_files", 0),
            "lab_validation_summary_file": lab_metadata.get("summary_file"),
        },
        "summary": summary,
        "access_breakdown": build_access_breakdown(records),
        "severity_breakdown": build_severity_breakdown(records),
        "image_families": {key: image_families.get(key, 0) for key in ("26.x", "17.x-25.x", "5.x-16.x", "unknown")},
        "version_pins": version_pins,
        "lab_validation": {
            "status": lab_validation_status,
            "evidence_document": lab_metadata["evidence_document"],
            "validated": len(lab_validated),
            "failed": len(lab_failed),
            "blocked": len(lab_blocked),
            "stale_evidence": summary["lab_validation_stale"],
            "not_validated_reproducible_labs": len(not_validated),
            "results": lab_results,
            "note": (
                "Live lab validation is owned by the lab-validation task; every lab is marked "
                "'not yet validated' until research/cve/playbook-labs.md exists."
                if not lab_metadata["evidence_document_exists"]
                else "Verdicts ingested from research/cve/playbook-labs.md and research/cve/playbook-runs/ evidence files; "
                "each lab is marked verified, failed or blocked instead of 'not yet validated'."
            ),
        },
        "gaps": gaps,
        "static_validation": {
            "checks_executed": total_checks,
            "errors": len(all_errors),
            "error_details": all_errors,
            "independent_validator": VALIDATOR,
        },
        "playbooks": records,
    }
    return payload, records, len(matrix)


# ---------------------------------------------------------------------------
# Markdown renderer
# ---------------------------------------------------------------------------


def md_cell(value) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def md_table(headers: "list[str]", rows: "list[list]"):
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(md_cell(cell) for cell in row) + " |")
    return "\n".join(lines)


def cve_list(cves: "list[str]", limit: int = 0) -> str:
    if not cves:
        return "-"
    shown = cves if limit <= 0 or len(cves) <= limit else cves[:limit]
    text = ", ".join("`" + cve + "`" for cve in shown)
    if len(shown) < len(cves):
        text += ", ... (" + str(len(cves) - len(shown)) + " more; see JSON report)"
    return text


def lab_validation_summary_note(lab: dict) -> str:
    """Human-readable summary of live lab evidence (data-driven, no hard-coded verdicts)."""
    results = lab.get("results") or []
    parts = []
    if lab.get("stale_evidence"):
        parts.append(
            "Warning: " + str(lab["stale_evidence"]) + " of " + str(len(results))
            + " evidence files were collected before the current detection-command revision; "
            "rerun the affected labs to refresh those verdicts."
        )
    if lab.get("failed"):
        parts.append(
            str(lab["failed"]) + " lab(s) failed; inspect the per-CVE notes above and the evidence "
            "document recorded by the live validation task."
        )
    if lab.get("blocked"):
        parts.append(
            str(lab["blocked"]) + " blocked row(s) are non-reproducible (no playbook-pinned lab); "
            "they are not counted as failures."
        )
    if lab.get("validated") and not lab.get("failed"):
        parts.append(
            "Validated labs matched the current detection commands; raw evidence is under "
            "research/cve/playbook-runs/."
        )
    return " ".join(parts) if parts else "No live lab evidence files yet."


def render_markdown(payload: dict, records: "list[dict]") -> str:
    summary = payload["summary"]
    access = payload["access_breakdown"]
    gaps = payload["gaps"]
    lab = payload["lab_validation"]
    lines = []
    add = lines.append
    add("# Playbook coverage report")
    add("")
    add(
        "Static coverage of the generated per-CVE lab corpus: one `playbooks/<CVE>/` folder per row of "
        "[`reports/cve-matrix.json`](../reports/cve-matrix.json). Generated by [`"
        + GENERATOR
        + "`](../"
        + GENERATOR
        + "); do not edit by hand, regenerate instead."
    )
    add("")
    add(
        "Inputs: matrix sha256 `" + payload["inputs"]["matrix_sha256"] + "`; playbook corpus sha256 `"
        + payload["inputs"]["playbook_corpus_sha256"] + "` ("
        + str(payload["inputs"]["playbook_yaml_files"]) + " playbooks, "
        + str(payload["inputs"]["compose_files"]) + " compose files)."
    )
    add("")
    add(
        "Lab validation: **" + lab["status"] + "**"
        + ("" if lab["evidence_document"] else " - `research/cve/playbook-labs.md` does not exist yet")
        + ". The report never claims a lab passed unless the lab evidence document (or a harness result under "
        "`research/cve/playbook-runs/`) says so."
    )
    add("")
    add("## Summary")
    add("")
    add(
        md_table(
            ["Metric", "Count"],
            [
                ["Matrix CVEs", summary["matrix_cves"]],
                ["Playbook folders", summary["playbook_folders"]],
                ["Playbooks found (`playbook.yaml`)", summary["playbooks_found"]],
                ["Compose files found", summary["compose_files_found"]],
                ["Reproducible labs (`reproducible: true`)", summary["reproducible_labs"]],
                ["Non-reproducible rows (explicit marker)", summary["non_reproducible_labs"]],
                ["Rows with a dedicated active/config check", summary["dedicated_check_rows"]],
                ["Runnable active checks (dedicated + reproducible)", summary["runnable_active_checks"]],
                ["Detection commands present", summary["detection_commands"]],
                ["Runnable commands (reproducible lab + command)", summary["runnable_commands"]],
                ["Automated `vulnerable_expect: finding`", summary["automated_vulnerable_expectations"]],
                ["Manual `vulnerable_expect`", summary["manual_vulnerable_expectations"]],
                ["Clean negative controls (`patched_expect: no_finding`)", summary["clean_negative_controls"]],
                ["Manual `patched_expect`", summary["manual_patched_expectations"]],
                ["Playbook-declared lab verification", summary["lab_verified_declared"]],
                ["End-to-end lab verified", summary["lab_validated"]],
                ["End-to-end lab failed", summary["lab_failed"]],
                ["End-to-end lab blocked", summary["lab_blocked"]],
                ["Lab evidence collected before the current command revision", summary["lab_validation_stale"]],
                ["Static validation checks executed", summary["static_checks"]],
                ["Static validation errors", summary["static_errors"]],
            ],
        )
    )
    add("")
    add(
        "Coverage status counts: "
        + ", ".join("`" + status + "` " + str(count) for status, count in summary["coverage_status"].items())
        + "."
    )
    add("")
    add("## Access breakdown")
    add("")
    rows = []
    for value in ACCESS_VALUES:
        overall = access["overall"].get(value, 0)
        if overall == 0 and access["reproducible"].get(value, 0) == 0:
            continue
        rows.append(
            [
                value,
                overall,
                access["reproducible"].get(value, 0),
                access["non_reproducible"].get(value, 0),
                access["active_checks"].get(value, 0),
                access["runnable_active_checks"].get(value, 0),
            ]
        )
    add(md_table(["Access", "CVEs", "Reproducible labs", "Non-reproducible", "Active checks", "Runnable active checks"], rows))
    add("")
    add(
        "Severity (overall / reproducible): "
        + ", ".join(
            "`" + severity + "` " + str(payload["severity_breakdown"]["overall"].get(severity, 0))
            + "/" + str(payload["severity_breakdown"]["reproducible"].get(severity, 0))
            for severity in SEVERITIES
        )
        + "."
    )
    add("")
    add(
        "Image families (reproducible labs): "
        + ", ".join("`" + family + "` " + str(count) for family, count in payload["image_families"].items())
        + ". Distinct pinned tags: vulnerable " + str(payload["version_pins"]["distinct_vulnerable_versions"])
        + ", patched " + str(payload["version_pins"]["distinct_patched_versions"]) + "."
    )
    add("")
    add(
        "Detection commands in the current corpus pass the disposable lab bootstrap credentials "
        "(`--admin-user admin --admin-password admin`) for every access level so authenticated version "
        "fingerprinting is deterministic; this is a lab convenience, not an access requirement for "
        "exploiting the CVE, and the harness only ever sends it to a validated local lab."
    )
    add("")
    add("## Coverage status semantics")
    add("")
    add(
        md_table(
            ["Status", "Count", "Meaning"],
            [
                [
                    "runnable",
                    summary["coverage_status"].get("runnable", 0),
                    "Reproducible lab plus an automated vulnerable expectation (`finding`); the harness can compare, the patched control is `no_finding` when a published fix tag exists.",
                ],
                [
                    "runnable_manual",
                    summary["coverage_status"].get("runnable_manual", 0),
                    "Reproducible lab but the expected result is `manual`: the lab can be built, yet the scanner result needs human review (no version-usable advisory range and no dedicated check).",
                ],
                [
                    "not_reproducible",
                    summary["coverage_status"].get("not_reproducible", 0),
                    "No Keycloak-server lab can be derived from the matrix; the compose file is a non-reproducible marker with no image or version claim.",
                ],
                [
                    "invalid",
                    summary["coverage_status"].get("invalid", 0),
                    "Static validation failed; the row must not be trusted until regenerated.",
                ],
            ],
        )
    )
    add("")
    dedicated = [record for record in records if record["coverage"]["active_check"]]
    if dedicated:
        add("## Runnable active checks")
        add("")
        add(
            "The matrix marks " + str(len(dedicated)) + " rows with a dedicated non-destructive check; "
            + str(sum(1 for record in dedicated if record["coverage"]["runnable"]))
            + " have a reproducible lab (the other " + str(sum(1 for record in dedicated if not record["coverage"]["runnable"]))
            + " are non-reproducible rows). Detection commands are safe checks only; `<target>` is the local lab URL."
        )
        add("")
        add(
            md_table(
                ["CVE", "Access", "Lab", "Active modules", "Command"],
                [
                    [
                        record["cve"],
                        record["access"],
                        "yes" if record["reproducible"] else "no",
                        ", ".join(record["detection"]["active_check_modules"]),
                        "`" + record["detection"]["command"] + "`",
                    ]
                    for record in dedicated
                ],
            )
        )
        add("")
    add("## Coverage gaps")
    add("")
    add("### Non-reproducible labs (" + str(gaps["non_reproducible_labs"]["count"]) + ")")
    add("")
    add(
        "These CVEs have no Keycloak-server version/tag that can form a real lab. The generator emits a "
        "`NON-REPRODUCIBLE` compose marker with no image or version; this report does not count them as labs."
    )
    add("")
    add(
        md_table(
            ["Reason", "Count", "CVEs"],
            [[group["label"], group["count"], cve_list(group["cves"])] for group in gaps["non_reproducible_labs"]["by_reason"]],
        )
    )
    add("")
    add("### Other coverage gaps")
    add("")
    add(
        md_table(
            ["Gap", "Count", "Notes"],
            [
                ["No dedicated active/config check", gaps["no_dedicated_check"]["count"], "Version-correlation (`core-cve-database`) only; see JSON for the CVE list."],
                ["Dedicated check but non-reproducible row", gaps["dedicated_but_not_runnable"]["count"], cve_list(gaps["dedicated_but_not_runnable"]["cves"])],
                ["Manual vulnerable expectation", gaps["manual_vulnerable_expectation"]["count"], "Non-reproducible rows plus reproducible rows without a version-usable advisory range; see JSON for the CVE list."],
                ["No clean patched negative control", gaps["no_clean_negative_control"]["count"], "`patched_expect: manual` (inferred negative-control tag or non-reproducible row); an end-to-end pass/fail cannot be asserted."],
                ["Reproducible but no version-usable range", gaps["reproducible_without_version_range"]["count"], cve_list(gaps["reproducible_without_version_range"]["cves"])],
                ["Labs not yet validated", gaps["labs_not_validated"]["count"], "Reproducible labs with no end-to-end lab evidence yet; see `docs/PLAYBOOK-COVERAGE.md`."],
                ["Failed/blocked labs", gaps["failed_or_blocked_labs"]["count"], cve_list(gaps["failed_or_blocked_labs"]["cves"])],
                ["Invalid playbooks", gaps["invalid_playbooks"]["count"], cve_list(gaps["invalid_playbooks"]["cves"])],
                ["Missing playbooks", gaps["missing_playbooks"]["count"], cve_list(gaps["missing_playbooks"]["cves"])],
            ],
        )
    )
    add("")
    add("## Static validation")
    add("")
    add(
        "This script executed " + str(payload["static_validation"]["checks_executed"]) + " static checks and found "
        + str(payload["static_validation"]["errors"]) + " error(s). The independent corpus validator is `"
        + VALIDATOR + "` (schema, matrix contract and generator determinism); zero errors here means the "
        "coverage-critical subset (identity, access, docker/compose consistency, detection command safety) holds."
    )
    add("")
    if payload["static_validation"]["error_details"]:
        add("Errors:")
        add("")
        for error in payload["static_validation"]["error_details"][:50]:
            add("- " + error)
        add("")
    add("## Lab validation")
    add("")
    add(
        "Status: **" + lab["status"] + "**. Validated: " + str(lab["validated"])
        + "; failed: " + str(lab["failed"]) + "; blocked: " + str(lab["blocked"])
        + "; reproducible labs without validation evidence: " + str(lab["not_validated_reproducible_labs"]) + "."
    )
    add("")
    add(lab["note"])
    add("")
    lab_results = lab.get("results") or []
    if lab_results:
        add("### Live lab results")
        add("")
        add(
            "Evidence files under `research/cve/playbook-runs/` (live validation task). "
            "The `stale` column marks evidence collected against an earlier detection-command "
            "revision than the one in the current corpus."
        )
        add("")
        add(
            md_table(
                ["CVE", "Verdict", "Expectation met", "Evidence", "Stale", "Note"],
                [
                    [
                        item["cve"],
                        item["status"],
                        "-" if item.get("expectation_met") is None else ("yes" if item["expectation_met"] else "no"),
                        "`" + str(item.get("evidence") or "-") + "`",
                        "yes" if item.get("stale") else "no",
                        str(item.get("note") or "")[:220] + ("..." if len(str(item.get("note") or "")) > 220 else ""),
                    ]
                    for item in lab_results
                ],
            )
        )
        add("")
        if lab.get("stale_evidence"):
            add(
                "Warning: " + str(lab["stale_evidence"]) + " of " + str(len(lab_results))
                + " evidence files were collected before the current detection-command revision; "
                "rerun the affected labs to refresh those verdicts."
            )
            add("")
        add(lab_validation_summary_note(lab))
        add("")
    add(
        "Live lab execution (Docker start, readiness wait, scan, teardown) is scripted by "
        "[`scripts/run-playbooks.py`](../scripts/run-playbooks.py) and is not run by this static generator. "
        "Only the lab-validation task may claim pass/fail results, recorded under `research/cve/playbook-labs.md` "
        "and `research/cve/playbook-runs/`."
    )
    add("")
    add("## Per-CVE coverage table")
    add("")
    add(
        "Full machine-readable detail (command, modules, expectations, versions) is in "
        "[`playbook-coverage.json`](playbook-coverage.json); the filterable version is "
        "[`playbook-coverage.html`](playbook-coverage.html)."
    )
    add("")
    rows = []
    for index, record in enumerate(records, 1):
        vuln = record["docker"]["vulnerable"]
        patched = record["docker"]["patched"]
        rows.append(
            [
                index,
                record["cve"],
                record["severity"],
                record["access"],
                "yes" if record["reproducible"] else "no",
                record["coverage"]["status"],
                (str(vuln.get("version")) if record["reproducible"] else "-"),
                (str(patched.get("version")) if record["reproducible"] else "-"),
                ", ".join(record["detection"]["active_check_modules"]) or "-",
                str(record["detection"]["vulnerable_expect"]) + " / " + str(record["detection"]["patched_expect"]),
                "declared" if record["detection"]["lab_verified"] else "-",
                record["coverage"]["lab_validation"],
            ]
        )
    add(
        md_table(
            ["#", "CVE", "Severity", "Access", "Lab", "Coverage", "Vulnerable tag", "Patched tag", "Active modules", "Expect", "Lab (playbook)", "Lab validation"],
            rows,
        )
    )
    add("")
    add("## Regenerate")
    add("")
    add("```")
    add("python3 scripts/playbook-coverage.py          # write JSON, Markdown and HTML reports")
    add("python3 scripts/playbook-coverage.py --check  # fail if the committed reports are stale")
    add("```")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTML renderer
# ---------------------------------------------------------------------------


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def badge(kind: str, label: str, title: str = "") -> str:
    title_attr = " title='" + esc(title) + "'" if title else ""
    return "<span class='badge " + esc(kind) + "'" + title_attr + ">" + esc(label) + "</span>"


def coverage_badge(record: dict) -> str:
    status = record["coverage"]["status"]
    return badge("st-" + status, COVERAGE_STATUS_LABELS.get(status, status))


def lab_badge(value: str) -> str:
    if value == "verified":
        return badge("lab-verified", "verified")
    if value == "failed":
        return badge("lab-failed", "failed")
    if value == "blocked":
        return badge("lab-blocked", "blocked")
    return badge("lab-none", "not yet validated")


def html_gap_chips(cves: "list[str]") -> str:
    if not cves:
        return "<span class='muted'>none</span>"
    return "".join("<span class='chip'>" + esc(cve) + "</span>" for cve in cves)


def render_html(payload: dict, records: "list[dict]") -> str:
    summary = payload["summary"]
    access = payload["access_breakdown"]
    gaps = payload["gaps"]
    lab = payload["lab_validation"]
    status_counts = summary["coverage_status"]

    rows_html = []
    for index, record in enumerate(records, 1):
        coverage = record["coverage"]
        vuln = record["docker"]["vulnerable"]
        patched = record["docker"]["patched"]
        active = record["detection"]["active_check_modules"]
        modules = (
            "<span class='muted'>core-cve-database</span>"
            if not active
            else "<span class='module'>" + esc(", ".join(active)) + "</span>"
        )
        if record["reproducible"]:
            vuln_cell = "<code>" + esc(vuln.get("version")) + "</code><span class='img'>" + esc(vuln.get("image")) + "</span>"
            patched_cell = "<code>" + esc(patched.get("version")) + "</code><span class='img'>" + esc(patched.get("image")) + "</span>"
            command = str(record["detection"]["command"] or "")
            command_cell = "<code class='cmd' title='" + esc(command) + "'>" + esc(command) + "</code>"
        else:
            vuln_cell = "<span class='muted'>no lab (n/a)</span>"
            patched_cell = "<span class='muted'>no lab (n/a)</span>"
            command_cell = (
                "<code class='cmd muted' title='" + esc(record["detection"]["command"])
                + "'>" + esc(record["detection"]["command"]) + "</code>"
            )
        search = " ".join(
            [
                record["cve"],
                record["title"],
                record["severity"],
                record["access"],
                coverage["status"],
                " ".join(record["detection"]["modules"]),
                str(record["matrix"].get("category") or ""),
                str(vuln.get("version") or ""),
                str(patched.get("version") or ""),
            ]
        )
        rows_html.append(
            "<tr data-sev='" + esc(record["severity"]) + "' data-access='" + esc(record["access"])
            + "' data-status='" + esc(coverage["status"]) + "' data-repro='" + ("yes" if record["reproducible"] else "no")
            + "' data-ded='" + ("yes" if coverage["active_check"] else "no")
            + "' data-lab='" + esc(coverage["lab_validation"]) + "' data-search='" + esc(search.lower()) + "'>"
            + "<td class='num'>" + str(index) + "</td>"
            + "<td class='cve'>" + esc(record["cve"]) + "</td>"
            + "<td>" + badge("sev-" + record["severity"], record["severity"].upper()) + "</td>"
            + "<td>" + badge("access-" + record["access"], record["access"]) + "</td>"
            + "<td>" + ("<span class='ok'>yes</span>" if record["reproducible"] else "<span class='muted'>no</span>") + "</td>"
            + "<td>" + coverage_badge(record) + "</td>"
            + "<td>" + vuln_cell + "</td>"
            + "<td>" + patched_cell + "</td>"
            + "<td>" + modules + "</td>"
            + "<td class='expect'>" + esc(record["detection"]["vulnerable_expect"]) + " / " + esc(record["detection"]["patched_expect"]) + "</td>"
            + "<td>" + lab_badge(coverage["lab_validation"]) + "</td>"
            + "<td class='cmdcell'>" + command_cell + "</td>"
            + "</tr>"
        )

    def option_list(values, empty_label: str) -> str:
        options = ["<option value=''>" + esc(empty_label) + "</option>"]
        for value, count in values:
            options.append("<option value='" + esc(value) + "'>" + esc(value) + " (" + str(count) + ")</option>")
        return "".join(options)

    sev_counts = Counter(record["severity"] for record in records)
    access_counts = access["overall"]
    status_options = [(status, status_counts.get(status, 0)) for status in COVERAGE_STATUS_ORDER]
    lab_options = []
    lab_counts = Counter(record["coverage"]["lab_validation"] for record in records)
    for value in LAB_STATUS_ORDER:
        if lab_counts.get(value):
            lab_options.append((value, lab_counts[value]))

    non_repro_rows = "".join(
        "<tr><td>" + esc(group["label"]) + "</td><td class='num'>" + str(group["count"]) + "</td>"
        + "<td class='chips'>" + html_gap_chips(group["cves"]) + "</td></tr>"
        for group in gaps["non_reproducible_labs"]["by_reason"]
    )
    other_gap_rows = [
        ("No dedicated active/config check", gaps["no_dedicated_check"]["count"], "Version-correlation only; full list in the JSON report."),
        ("Dedicated check on a non-reproducible row", gaps["dedicated_but_not_runnable"]["count"], html_gap_chips(gaps["dedicated_but_not_runnable"]["cves"])),
        ("Manual vulnerable expectation", gaps["manual_vulnerable_expectation"]["count"], "Non-reproducible rows and reproducible rows without a version-usable range; list in JSON."),
        ("No clean patched negative control", gaps["no_clean_negative_control"]["count"], "<code>patched_expect: manual</code>; no automatic pass/fail assertion."),
        ("Reproducible but no version-usable range", gaps["reproducible_without_version_range"]["count"], html_gap_chips(gaps["reproducible_without_version_range"]["cves"])),
        ("Labs not yet validated", gaps["labs_not_validated"]["count"], "No end-to-end lab evidence yet; owned by the lab-validation task."),
        ("Failed / blocked labs", gaps["failed_or_blocked_labs"]["count"], html_gap_chips(gaps["failed_or_blocked_labs"]["cves"])),
        ("Invalid playbooks", gaps["invalid_playbooks"]["count"], html_gap_chips(gaps["invalid_playbooks"]["cves"])),
        ("Missing playbooks", gaps["missing_playbooks"]["count"], html_gap_chips(gaps["missing_playbooks"]["cves"])),
    ]
    other_gap_html = "".join(
        "<tr><td>" + esc(label) + "</td><td class='num'>" + str(count) + "</td><td>" + notes + "</td></tr>"
        for label, count, notes in other_gap_rows
    )

    lab_results = lab.get("results") or []
    if lab_results:
        lab_result_rows = []
        for item in lab_results:
            expectation = "-" if item.get("expectation_met") is None else ("yes" if item["expectation_met"] else "no")
            revision = "<span class='stale'>stale</span>" if item.get("stale") else "<span class='ok'>current</span>"
            lab_result_rows.append(
                "<tr><td class='cve'>" + esc(item["cve"]) + "</td><td>" + lab_badge(str(item.get("status") or "")) + "</td>"
                + "<td>" + expectation + "</td>"
                + "<td><code>" + esc(item.get("evidence") or "-") + "</code></td>"
                + "<td>" + revision + "</td>"
                + "<td class='labnote'>" + esc(str(item.get("note") or "")) + "</td></tr>"
            )
        lab_results_table = (
            "<table class='gaps labresults'><thead><tr><th>CVE</th><th>Verdict</th><th>Expectation met</th>"
            "<th>Evidence</th><th>Corpus revision</th><th>Note</th></tr></thead><tbody>"
            + "".join(lab_result_rows)
            + "</tbody></table>"
        )
    else:
        lab_results_table = "<div class='note'>No live lab evidence files yet.</div>"
    lab_shared_note = lab_validation_summary_note(lab)

    html_doc = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Playbook coverage - keyclohack</title>
<style>
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; font: 14px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0b1020; color: #dce3f0; }
header { padding: 28px 24px 14px; background: linear-gradient(120deg, #10182e, #151f3a 60%, #0e1730); border-bottom: 1px solid #24304d; }
h1 { margin: 0 0 6px; font-size: 24px; color: #fff; }
h2 { font-size: 18px; margin: 28px 0 10px; color: #fff; }
.sub { color: #9aa8c4; max-width: 1250px; }
.sub code, .legend code { color: #bfdbfe; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 18px 24px 8px; }
.card { background: #111a2f; border: 1px solid #223052; border-radius: 10px; padding: 10px 14px; min-width: 132px; }
.card b { display: block; font-size: 21px; color: #fff; }
.card span { color: #8fa0be; font-size: 11.5px; text-transform: uppercase; letter-spacing: .04em; }
.card em { display: block; font-style: normal; color: #6f82a6; font-size: 11px; margin-top: 2px; }
.card.good b { color: #86efac; } .card.warn b { color: #fcd34d; } .card.bad b { color: #fca5a5; }
.controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; padding: 12px 24px; position: sticky; top: 0; z-index: 5; background: #0d1426; border-bottom: 1px solid #1f2b46; }
input, select { background: #101a2f; color: #dce3f0; border: 1px solid #2a3a5e; border-radius: 7px; padding: 8px 10px; font-size: 13px; }
input[type=search] { min-width: 280px; flex: 1; }
button { background: #1b2a49; color: #cfe0ff; border: 1px solid #365280; border-radius: 7px; padding: 8px 12px; cursor: pointer; }
button:hover { background: #23365d; }
#count { color: #8fa0be; margin-left: auto; }
main { padding: 12px 24px 70px; }
table { width: 100%; border-collapse: collapse; background: #0f1729; border: 1px solid #1f2b46; border-radius: 10px; }
thead th { position: sticky; top: var(--controls-h, 60px); z-index: 4; background: #16213a; color: #b9c8e6; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: .05em; padding: 9px 8px; cursor: pointer; white-space: nowrap; border-bottom: 1px solid #2a3a5e; }
thead th:first-child { border-top-left-radius: 9px; } thead th:last-child { border-top-right-radius: 9px; }
tbody td { padding: 7px 8px; border-bottom: 1px solid #18233c; vertical-align: top; font-size: 12.5px; }
tbody tr:hover { background: #142039; }
td.num { color: #6f82a6; text-align: right; width: 44px; }
td.cve { font-weight: 700; white-space: nowrap; color: #9fc4ff; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 10.5px; font-weight: 800; letter-spacing: .03em; text-transform: uppercase; white-space: nowrap; border: 1px solid transparent; }
.sev-critical { background: #7f1d1d; color: #fecaca; } .sev-high { background: #7c2d12; color: #fed7aa; }
.sev-medium { background: #713f12; color: #fde68a; } .sev-low { background: #14532d; color: #bbf7d0; } .sev-info { background: #1e3a5f; color: #bfdbfe; }
.access-unauth { background: #450a0a; color: #fecaca; border-color: #b91c1c; } .access-user { background: #172554; color: #bfdbfe; border-color: #1d4ed8; }
.access-admin { background: #3b0764; color: #e9d5ff; border-color: #9333ea; } .access-unknown { background: #1f2937; color: #d1d5db; border-color: #4b5563; }
.st-runnable { background: #052e16; color: #86efac; border-color: #16a34a; }
.st-runnable_manual { background: #172554; color: #bfdbfe; border-color: #2563eb; }
.st-not_reproducible { background: #3b2f10; color: #fcd34d; border-color: #a16207; }
.st-invalid { background: #450a0a; color: #fecaca; border-color: #b91c1c; }
.lab-verified { background: #052e16; color: #86efac; border-color: #16a34a; } .lab-failed { background: #450a0a; color: #fecaca; border-color: #b91c1c; }
.lab-blocked { background: #3b2f10; color: #fcd34d; border-color: #a16207; } .lab-none { background: #1f2937; color: #9ca3af; border-color: #4b5563; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; color: #bfdbfe; }
.img { display: none; }
code.cmd { display: block; max-width: 330px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #93c5fd; }
td.cmdcell { max-width: 330px; }
.expect { white-space: nowrap; }
.ok { color: #86efac; font-weight: 700; }
.muted { color: #66748f; }
.module { color: #c4b5fd; }
.chip { display: inline-block; margin: 1px 3px 1px 0; padding: 1px 6px; border: 1px solid #263653; border-radius: 4px; color: #9fb2d2; background: #0b1324; font-size: 11px; white-space: nowrap; }
.chips { max-width: 900px; }
.stale { display: inline-block; padding: 1px 6px; border-radius: 4px; background: #3b2f10; color: #fcd34d; border: 1px solid #a16207; font-size: 10px; font-weight: 700; letter-spacing: .04em; }
td.labnote { max-width: 470px; color: #b9c8e6; }
.labresults td { font-size: 12px; }
.gaps table td { font-size: 12px; }
.legend { margin: 22px 0 0; padding: 14px 16px; border: 1px solid #223052; border-radius: 10px; color: #9fb0cf; background: #0f1729; }
.legend b { color: #dce3f0; }
.note { margin: 10px 0; padding: 10px 14px; border-left: 3px solid #a16207; background: #1c1a10; border-radius: 6px; color: #e7d8a8; }
.acctable { display: flex; gap: 10px; flex-wrap: wrap; margin: 10px 0 0; }
.acctable .card { min-width: 148px; }
#empty { display: none; margin: 18px 0; padding: 18px; border: 1px dashed #2a3a5e; border-radius: 9px; color: #8fa0be; text-align: center; }
#empty.visible { display: block; }
@media (max-width: 1100px) { td.cmdcell, .cmdcell { display: none; } }
@media print { .controls, #empty { display: none !important; } thead th { position: static; } body { background: #fff; color: #111; } table { background: #fff; } }
</style>
</head>
<body>
<header>
  <h1>Playbook coverage report</h1>
  <div class="sub">Static coverage of the generated per-CVE lab corpus (<code>playbooks/&lt;CVE&gt;/</code>, one folder per row of <code>reports/cve-matrix.json</code>). Generated by <code>__GENERATOR__</code>. Filters: search, severity, access, coverage status, reproducible, dedicated check, lab validation; click a header to sort. Machine-readable detail: <a href="playbook-coverage.json">JSON</a> - <a href="playbook-coverage.md">Markdown</a>.</div>
</header>
<div class="cards">
  <div class="card"><b>__TOTAL__</b><span>Total CVEs</span></div>
  <div class="card"><b>__PLAYBOOKS__</b><span>Playbook folders</span><em>__FOUND__ playbook.yaml parsed</em></div>
  <div class="card good"><b>__REPRO__</b><span>Reproducible labs</span><em>__NONREPRO__ non-reproducible</em></div>
  <div class="card"><b>__DEDICATED__</b><span>Active checks</span><em>__RUNNABLEDED__ runnable</em></div>
  <div class="card"><b>__COMMANDS__</b><span>Runnable commands</span><em>__DETECT__ detection commands total</em></div>
  <div class="card good"><b>__NEGATIVE__</b><span>Negative controls</span><em>patched_expect = no_finding</em></div>
  <div class="card __LABCLASS__"><b>__LABVALIDATED__</b><span>Labs verified</span><em>__LABFAILED__ failed - __LABBLOCKED__ blocked - __LABMISSING__ not yet validated</em></div>
</div>
<div class="controls">
  <input id="q" type="search" placeholder="Search CVE, title, module, version, access, status...">
  <select id="sev">__SEVOPTS__</select>
  <select id="access">__ACCESSOPTS__</select>
  <select id="status">__STATUSOPTS__</select>
  <select id="repro"><option value="">Lab: all</option><option value="yes">Reproducible only</option><option value="no">Non-reproducible only</option></select>
  <select id="ded"><option value="">Checks: all</option><option value="yes">Dedicated check</option><option value="no">Version-only</option></select>
  <select id="lab">__LABOPTS__</select>
  <button id="reset">Reset</button>
  <span id="count"></span>
</div>
<main>
<h2>Access and status breakdown</h2>
<div class="acctable">
  <div class="card"><b>__ACCTOTAL__</b><span>All CVEs</span><em>unauth __ACCUNAUTH__ - user __ACCUSER__ - admin __ACCADMIN__ - unknown __ACCUNKNOWN__</em></div>
  <div class="card"><b>__ACCREPRO__</b><span>Reproducible labs by access</span><em>unauth __ACCRUNAUTH__ - user __ACCRUSER__ - admin __ACCRADMIN__</em></div>
  <div class="card"><b>__ACCDED__</b><span>Active checks by access</span><em>unauth __ACCDUNAUTH__ - user __ACCDUSER__ - admin __ACCDADMIN__</em></div>
  <div class="card"><b>__RUNNABLE__</b><span>Runnable coverage status</span><em>__RUNNABLEMANUAL__ runnable-manual - __NOTREPRO__ not reproducible</em></div>
</div>
<h2>Coverage table</h2>
<table id="t">
<thead><tr>
  <th>#</th><th>CVE</th><th>Severity</th><th>Access</th><th>Lab</th><th>Coverage</th><th>Vulnerable</th><th>Patched</th><th>Active modules</th><th>Expect (vuln/patched)</th><th>Lab validation</th><th>Detection command</th>
</tr></thead>
<tbody>
__ROWS__
</tbody>
</table>
<div id="empty">No CVEs match the current filters.</div>
<h2>Coverage gaps</h2>
<div class="note">Non-reproducible rows cannot be turned into labs by adding an image: the vulnerable version lives in a bundled component, no published image tag exists inside the affected range, or no patched tag exists yet. No version is invented for them.</div>
<table class="gaps">
<thead><tr><th>Non-reproducible reason</th><th>Count</th><th>CVEs</th></tr></thead>
<tbody>
__NONREPROROWS__
</tbody>
</table>
<table class="gaps">
<thead><tr><th>Other gap</th><th>Count</th><th>Notes / CVEs</th></tr></thead>
<tbody>
__OTHERGAPROWS__
</tbody>
</table>
<h2>Lab validation</h2>
<div class="note">Status: <b>__LABSTATUS__</b>. Verified: __LABVALIDATED__; failed: __LABFAILED__; blocked: __LABBLOCKED__; reproducible labs without validation evidence: __LABMISSING__; evidence collected before the current command revision: __LABSTALE__. __LABNOTE__</div>
__LABRESULTSTABLE__
<div class="note">__LABSHAREDNOTE__</div>
<div class="legend">
  <b>Coverage status:</b> <span class="badge st-runnable">runnable</span> reproducible lab + automated vulnerable expectation; <span class="badge st-runnable_manual">runnable (manual)</span> lab builds but the expected result is manual; <span class="badge st-not_reproducible">not reproducible</span> no Keycloak-server lab can be derived; <span class="badge st-invalid">invalid</span> static validation failed.
  &nbsp; <b>Lab validation:</b> <span class="badge lab-verified">verified</span> / <span class="badge lab-failed">failed</span> / <span class="badge lab-blocked">blocked</span> are ingested from <code>research/cve/playbook-labs.md</code> and <code>research/cve/playbook-runs/</code> evidence files; labs without evidence stay <span class="badge lab-none">not yet validated</span>.
  &nbsp; <b>Active modules</b> are the non-destructive dedicated checks named by the matrix; empty means version-correlation only. Detection commands are safe checks: no exploit payloads, no state-changing flags; <code>&lt;target&gt;</code> is replaced with the local lab URL by <code>scripts/run-playbooks.py</code>.
  &nbsp; Inputs: matrix sha256 <code>__MATRIXDIGEST__</code>, corpus sha256 <code>__CORPUSDIGEST__</code>.
</div>
</main>
<script>
const rows = Array.from(document.querySelectorAll('#t tbody tr'));
const controls = document.querySelector('.controls');
function syncStickyOffset() { document.documentElement.style.setProperty('--controls-h', controls.offsetHeight + 'px'); }
syncStickyOffset();
window.addEventListener('resize', syncStickyOffset);
const q = document.getElementById('q'), sev = document.getElementById('sev'), acc = document.getElementById('access');
const status = document.getElementById('status'), repro = document.getElementById('repro'), ded = document.getElementById('ded');
const lab = document.getElementById('lab'), count = document.getElementById('count'), empty = document.getElementById('empty');
function apply() {
  const text = q.value.toLowerCase();
  let shown = 0;
  for (const tr of rows) {
    const ok = (!text || tr.dataset.search.includes(text))
      && (!sev.value || tr.dataset.sev === sev.value)
      && (!acc.value || tr.dataset.access === acc.value)
      && (!status.value || tr.dataset.status === status.value)
      && (!repro.value || tr.dataset.repro === repro.value)
      && (!ded.value || tr.dataset.ded === ded.value)
      && (!lab.value || tr.dataset.lab === lab.value);
    tr.style.display = ok ? '' : 'none';
    if (ok) shown++;
  }
  count.textContent = shown + ' / ' + rows.length + ' CVEs';
  empty.classList.toggle('visible', shown === 0);
}
[q, sev, acc, status, repro, ded, lab].forEach(el => el.addEventListener('input', apply));
document.getElementById('reset').addEventListener('click', () => {
  q.value=''; sev.value=''; acc.value=''; status.value=''; repro.value=''; ded.value=''; lab.value=''; apply();
});
document.querySelectorAll('#t thead th').forEach((th, idx) => th.addEventListener('click', () => {
  const tbody = document.querySelector('#t tbody');
  const sorted = rows.slice().sort((a, b) => a.children[idx].textContent.localeCompare(b.children[idx].textContent, undefined, {numeric: true}));
  sorted.forEach(r => tbody.appendChild(r));
}));
apply();
</script>
</body>
</html>
"""
    replacements = {
        "__GENERATOR__": esc(GENERATOR),
        "__TOTAL__": str(summary["matrix_cves"]),
        "__PLAYBOOKS__": str(summary["playbook_folders"]),
        "__FOUND__": str(summary["playbooks_found"]),
        "__REPRO__": str(summary["reproducible_labs"]),
        "__NONREPRO__": str(summary["non_reproducible_labs"]),
        "__DEDICATED__": str(summary["dedicated_check_rows"]),
        "__RUNNABLEDED__": str(summary["runnable_active_checks"]),
        "__COMMANDS__": str(summary["runnable_commands"]),
        "__DETECT__": str(summary["detection_commands"]),
        "__NEGATIVE__": str(summary["clean_negative_controls"]),
        "__LABVALIDATED__": str(lab["validated"]),
        "__LABSTATUS__": esc(lab["status"]),
        "__LABCLASS__": "good" if lab["validated"] else ("bad" if lab["failed"] else "warn"),
        "__SEVOPTS__": option_list(
            [(severity, sev_counts.get(severity, 0)) for severity in SEVERITIES if sev_counts.get(severity)],
            "All severities",
        ),
        "__ACCESSOPTS__": option_list(
            [(value, access_counts.get(value, 0)) for value in ACCESS_VALUES if access_counts.get(value)],
            "Access: all",
        ),
        "__STATUSOPTS__": option_list(status_options, "Status: all"),
        "__LABOPTS__": option_list(lab_options, "Lab validation: all"),
        "__ACCTOTAL__": str(summary["matrix_cves"]),
        "__ACCUNAUTH__": str(access_counts.get("unauth", 0)),
        "__ACCUSER__": str(access_counts.get("user", 0)),
        "__ACCADMIN__": str(access_counts.get("admin", 0)),
        "__ACCUNKNOWN__": str(access_counts.get("unknown", 0)),
        "__ACCREPRO__": str(summary["reproducible_labs"]),
        "__ACCRUNAUTH__": str(access["reproducible"].get("unauth", 0)),
        "__ACCRUSER__": str(access["reproducible"].get("user", 0)),
        "__ACCRADMIN__": str(access["reproducible"].get("admin", 0)),
        "__ACCDED__": str(summary["dedicated_check_rows"]),
        "__ACCDUNAUTH__": str(access["active_checks"].get("unauth", 0)),
        "__ACCDUSER__": str(access["active_checks"].get("user", 0)),
        "__ACCDADMIN__": str(access["active_checks"].get("admin", 0)),
        "__RUNNABLE__": str(status_counts.get("runnable", 0)),
        "__RUNNABLEMANUAL__": str(status_counts.get("runnable_manual", 0)),
        "__NOTREPRO__": str(status_counts.get("not_reproducible", 0)),
        "__ROWS__": "\n".join(rows_html),
        "__NONREPROROWS__": non_repro_rows,
        "__OTHERGAPROWS__": other_gap_html,
        "__LABFAILED__": str(lab["failed"]),
        "__LABBLOCKED__": str(lab["blocked"]),
        "__LABMISSING__": str(lab["not_validated_reproducible_labs"]),
        "__LABSTALE__": str(lab.get("stale_evidence", 0)),
        "__LABNOTE__": esc(lab["note"]),
        "__LABRESULTSTABLE__": lab_results_table,
        "__LABSHAREDNOTE__": esc(lab_shared_note),
        "__MATRIXDIGEST__": esc(payload["inputs"]["matrix_sha256"]),
        "__CORPUSDIGEST__": esc(payload["inputs"]["playbook_corpus_sha256"]),
    }
    for key, value in replacements.items():
        html_doc = html_doc.replace(key, value)
    return html_doc


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def write_artifact(path: Path, content: str) -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)


def print_summary(payload: dict) -> None:
    summary = payload["summary"]
    print("playbook coverage report")
    print("  matrix CVEs:                 " + str(summary["matrix_cves"]))
    print("  playbook folders:            " + str(summary["playbook_folders"]))
    print("  playbooks parsed:            " + str(summary["playbooks_found"]))
    print("  reproducible labs:           " + str(summary["reproducible_labs"]))
    print("  non-reproducible rows:       " + str(summary["non_reproducible_labs"]))
    print("  dedicated-check rows:        " + str(summary["dedicated_check_rows"]))
    print("  runnable active checks:      " + str(summary["runnable_active_checks"]))
    print("  runnable commands:           " + str(summary["runnable_commands"]))
    print("  clean negative controls:     " + str(summary["clean_negative_controls"]))
    print("  manual vulnerable expects:   " + str(summary["manual_vulnerable_expectations"]))
    print("  lab-verified (declared):     " + str(summary["lab_verified_declared"]))
    print("  lab verified/failed/blocked: " + str(summary["lab_validated"]) + "/" + str(summary["lab_failed"]) + "/" + str(summary["lab_blocked"]) + " (" + summary["lab_validation_status"] + ")")
    print("  lab evidence (stale):        " + str(summary["lab_validation_stale"]))
    print("  access (all):                " + ", ".join(str(k) + "=" + str(v) for k, v in payload["access_breakdown"]["overall"].items()))
    print("  coverage status:             " + ", ".join(str(k) + "=" + str(v) for k, v in summary["coverage_status"].items()))
    print("  static checks / errors:      " + str(summary["static_checks"]) + " / " + str(summary["static_errors"]))


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="do not write; exit 1 if the committed reports are stale")
    parser.add_argument("--json", action="store_true", help="print the machine-readable JSON payload only")
    parser.add_argument("--quiet", action="store_true", help="print the summary only")
    args = parser.parse_args(argv)

    try:
        payload, records, matrix_count = build_reports()
    except SystemExit as exc:
        print("ERROR: " + str(exc), file=sys.stderr)
        return 1

    json_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    markdown_text = render_markdown(payload, records) + "\n"
    html_text = render_html(payload, records) + "\n"
    artifacts = ((JSON_PATH, json_text), (MD_PATH, markdown_text), (HTML_PATH, html_text))

    summary = payload["summary"]
    if summary["static_errors"]:
        print("ERROR: static validation failed with " + str(summary["static_errors"]) + " error(s):", file=sys.stderr)
        for error in payload["static_validation"]["error_details"][:40]:
            print("  - " + error, file=sys.stderr)
        print("reports were still written for inspection; fix and regenerate.", file=sys.stderr)

    if args.check:
        stale = []
        for path, content in artifacts:
            if not path.exists():
                stale.append(str(path.relative_to(ROOT)) + " (missing)")
            elif path.read_text(encoding="utf-8") != content:
                stale.append(str(path.relative_to(ROOT)) + " (stale)")
        if stale:
            print("ERROR: coverage reports are stale:", file=sys.stderr)
            for item in stale:
                print("  - " + item, file=sys.stderr)
            return 1
        if not args.quiet:
            print_summary(payload)
            print("")
            print("RESULT: OK - reports are up to date.")
        return 0

    if not args.json:
        for path, content in artifacts:
            write_artifact(path, content)
    if args.json:
        print(json_text, end="")
    elif not args.quiet:
        print_summary(payload)
        print("")
        print("artifacts: reports/playbook-coverage.json, .md, .html")
        if summary["static_errors"] == 0:
            print(
                "RESULT: OK - " + str(matrix_count) + " matrix CVEs covered by " + str(summary["playbook_folders"])
                + " playbooks; " + str(summary["static_checks"]) + " static checks passed."
            )
        else:
            print("RESULT: FAILED static validation; see errors above.")
    else:
        print_summary(payload)
    return 0 if summary["static_errors"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
