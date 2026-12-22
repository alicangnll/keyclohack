#!/usr/bin/env python3
"""Generate one reproducible CVE playbook per row of reports/cve-matrix.json.

The generator is deterministic and offline: it reads the committed CVE matrix
(and research/cve/vulnrichment.json for SSVC/KEV notes) plus the pinned image-tag
snapshot below, and writes playbooks/<CVE-ID>/playbook.yaml and
playbooks/<CVE-ID>/docker-compose.yml.  Running it twice produces byte-identical
output.  It never pulls or runs a container and never sends network traffic.

Schema: see docs/PLAYBOOKS.md.
Validate with: python3 scripts/validate-playbooks.py
Regenerate/check with: python3 scripts/generate-playbooks.py [--check]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATRIX_PATH = ROOT / "reports" / "cve-matrix.json"
VULNRICHMENT_PATH = ROOT / "research" / "cve" / "vulnrichment.json"
PLAYBOOKS_DIR = ROOT / "playbooks"

SCHEMA_VERSION = 1
SNAPSHOT_DATE = "2026-11-26"
IMAGE_REPOSITORY = "quay.io/keycloak/keycloak"
# The deprecated jboss/keycloak repository is not pinned: the registry probe on
# SNAPSHOT_DATE returns "object not found" for it, so claiming one of its tags
# would be a false reproducibility claim.  The older Keycloak releases are still
# served by the quay.io repository (tags 5.0.0 ... 16.1.1), which is what the
# snapshot below records.
JBOSS_REPOSITORY = "jboss/keycloak"
VULNERABLE_PORT = 8080
PATCHED_PORT = 8081
CONTAINER_PORT = 8080

# Plain (non-preview, non-build) release tags read from the public
# https://quay.io/api/v1/repository/keycloak/keycloak/tag/ registry API on
# 2026-11-26.  Every version pinned in a generated playbook must be in this
# snapshot; refresh the snapshot deliberately, together with the docs, when a
# newer release line is needed.
TAG_SNAPSHOT = (
    "5.0.0", "6.0.0", "6.0.1", "7.0.0", "7.0.1", "8.0.0", "8.0.1", "8.0.2",
    "9.0.0", "9.0.2", "9.0.3", "10.0.0", "10.0.1", "10.0.2",
    "11.0.0", "11.0.1", "11.0.2", "11.0.3",
    "12.0.0", "12.0.1", "12.0.2", "12.0.3", "12.0.4",
    "13.0.0", "13.0.1", "14.0.0", "15.0.0", "15.0.1", "15.0.2",
    "15.1.0", "15.1.1", "16.0.0", "16.1.0", "16.1.1",
    "17.0.0", "17.0.1", "18.0.0", "18.0.1", "18.0.2",
    "19.0.0", "19.0.1", "19.0.2", "19.0.3",
    "20.0.0", "20.0.1", "20.0.2", "20.0.3", "20.0.5",
    "21.0.0", "21.0.1", "21.0.2", "21.1.0", "21.1.1", "21.1.2",
    "22.0.0", "22.0.1", "22.0.2", "22.0.3", "22.0.4", "22.0.5",
    "23.0.0", "23.0.1", "23.0.2", "23.0.3", "23.0.4", "23.0.5", "23.0.6", "23.0.7",
    "24.0.0", "24.0.1", "24.0.2", "24.0.3", "24.0.4", "24.0.5",
    "25.0.0", "25.0.1", "25.0.2", "25.0.4", "25.0.5", "25.0.6",
    "26.0.0", "26.0.1", "26.0.2", "26.0.4", "26.0.5", "26.0.6", "26.0.7", "26.0.8",
    "26.1.0", "26.1.1", "26.1.2", "26.1.3", "26.1.4", "26.1.5",
    "26.2.0", "26.2.1", "26.2.2", "26.2.3", "26.2.4", "26.2.5",
    "26.3.0", "26.3.1", "26.3.2", "26.3.3", "26.3.4", "26.3.5",
    "26.4.0", "26.4.1", "26.4.2", "26.4.4", "26.4.5", "26.4.6", "26.4.7",
    "26.5.0", "26.5.1", "26.5.2", "26.5.3", "26.5.4", "26.5.5", "26.5.6", "26.5.7",
    "26.6.0", "26.6.1", "26.6.2", "26.6.3", "26.6.4",
    "26.7.0", "26.7.1", "26.7.2", "26.7.3", "26.7.4", "26.7.5",
    "26.8.0", "26.8.1", "26.8.2",
)

VERSION_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[.\-+].*)?$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
COMPONENT_MARKERS = (
    "component dependency",
    "not a keycloak-server version",
    "component-scoped",
    "not keycloak-specific",
    "adapter/tool component",
)
COMPONENT_WORDS = (
    "gatekeeper",
    "node.js adapter",
    "nodejs adapter",
    "httpd-client-install",
    "apicast",
)
SELF_REGISTRATION_WORDS = (
    "self-registration",
    "self registration",
    "self-register",
    "registrationallowed",
    "registration allowed",
    "open registration",
    "user registration",
    "invitation token",
)

REASON_TEXT = {
    "dependency": (
        "matrix category 'dependency': the CVE is a bundled third-party dependency, not a "
        "Keycloak-server version"
    ),
    "component": (
        "matrix marks the affected range as component-scoped (not a Keycloak-server version)"
    ),
    "no-range": "the matrix row has no Keycloak-server version range (advisory range unknown)",
    "no-vulnerable-tag": (
        "no published Keycloak image tag in the pinned registry snapshot falls inside "
        "the affected range (the snapshot starts at 5.0.0 and has no tag for exact "
        "unpublished patch versions)"
    ),
    "no-patched-tag": (
        "no published Keycloak image tag exists above the affected upper bound, so a "
        "patched negative control cannot be built"
    ),
}


# ---------------------------------------------------------------------------
# Version and range handling
# ---------------------------------------------------------------------------
def version_key(value: str):
    """Return a comparable (major, minor, patch) tuple or None."""
    if value is None:
        return None
    match = VERSION_RE.match(str(value).strip())
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())


_SORTED_TAGS = tuple(sorted(TAG_SNAPSHOT, key=version_key))
TAG_SET = frozenset(TAG_SNAPSHOT)

# Lab-verified CVEs whose playbook pins image tags that predate or postdate the pinned
# registry snapshot (for example a fix release published after the snapshot was taken).
# Keyed by CVE; values are the (vulnerable, patched) image tags documented in the lab
# report referenced by the matrix row's lab_evidence field.
LAB_PINNED_TAGS = {
    "CVE-2026-127227": ("26.8.2", "26.8.3"),
}


def _parse_range_expr(raw: str):
    """Parse one matrix range expression into a branch dict, or return None."""
    text = " ".join(str(raw).split())
    ver = r"(\d[\w.]*)"

    def branch(lower=None, lower_inc=False, upper=None, upper_inc=False):
        return {
            "lower": lower,
            "lower_inclusive": lower_inc,
            "upper": upper,
            "upper_inclusive": upper_inc,
            "text": text,
        }

    match = re.match(r"^<=\s*" + ver + r"$", text)
    if match:
        return branch(upper=match.group(1), upper_inc=True)
    match = re.match(r"^<\s*" + ver + r"$", text)
    if match:
        return branch(upper=match.group(1))
    match = re.match(
        r"^(>=|>)\s*" + ver + r"\s*(?:,|\s)\s*(<=|<)\s*" + ver + r"$", text
    )
    if match:
        return branch(
            lower=match.group(2),
            lower_inc=(match.group(1) == ">="),
            upper=match.group(4),
            upper_inc=(match.group(3) == "<="),
        )
    match = re.match(r"^(>=|>)\s*" + ver + r"$", text)
    if match:
        return branch(lower=match.group(2), lower_inc=(match.group(1) == ">="))
    match = re.match(r"^=\s*" + ver + r"$", text)
    if match:
        return branch(
            lower=match.group(1), lower_inc=True, upper=match.group(1), upper_inc=True
        )
    match = re.match(r"^" + ver + r"$", text)
    if match:
        return branch(
            lower=match.group(1), lower_inc=True, upper=match.group(1), upper_inc=True
        )
    return None


def _branches_from_ranges(ranges) -> "list[dict] | None":
    branches = []
    for raw in ranges or ():
        branch = _parse_range_expr(raw)
        if branch is None:
            return None
        branches.append(branch)
    return branches or None


def _branches_from_range_display(row) -> "list[dict] | None":
    display = (row.get("range_display") or "").strip()
    if not display:
        return None
    if display.lower().startswith("unknown"):
        return None
    cleaned = re.sub(r"^Keycloak:\s*", "", display)
    cleaned = re.sub(r"\s*\(NVD CPE\).*$", "", cleaned)
    cleaned = re.sub(r"\s*\(CVEProject[^)]*\)\s*$", "", cleaned)
    if re.search(r"component|adapter|gatekeeper|httpd|apicast", cleaned, re.IGNORECASE):
        return None
    pieces = [piece.strip() for piece in cleaned.split(";") if piece.strip()]
    branches = []
    for piece in pieces:
        branch = _parse_range_expr(piece)
        if branch is None:
            return None
        branches.append(branch)
    return branches or None


def server_branches(row) -> "list[dict] | None":
    """Keycloak-server version branches for a matrix row, or None."""
    if row.get("ranges"):
        branches = _branches_from_ranges(row["ranges"])
        if branches:
            return branches
    branches = _branches_from_range_display(row)
    if branches:
        return branches
    minimum = (row.get("min_version") or "").strip()
    maximum = (row.get("max_version") or "").strip()
    if minimum and maximum:
        if version_key(minimum) == version_key(maximum):
            return [{
                "lower": minimum,
                "lower_inclusive": True,
                "upper": maximum,
                "upper_inclusive": True,
                "text": "= " + minimum,
            }]
        return [{
            "lower": minimum,
            "lower_inclusive": True,
            "upper": maximum,
            "upper_inclusive": True,
            "text": ">= " + minimum + ", <= " + maximum,
        }]
    if maximum:
        return [{
            "lower": None,
            "lower_inclusive": False,
            "upper": maximum,
            "upper_inclusive": False,
            "text": "< " + maximum,
        }]
    if minimum:
        return [{
            "lower": minimum,
            "lower_inclusive": True,
            "upper": None,
            "upper_inclusive": False,
            "text": ">= " + minimum,
        }]
    return None


def branch_contains(branch, version: str) -> bool:
    key = version_key(version)
    if key is None:
        return False
    lower = branch.get("lower")
    if lower is not None:
        lower_key = version_key(lower)
        if lower_key is None:
            return False
        if branch.get("lower_inclusive"):
            if key < lower_key:
                return False
        elif key <= lower_key:
            return False
    upper = branch.get("upper")
    if upper is not None:
        upper_key = version_key(upper)
        if upper_key is None:
            return False
        if branch.get("upper_inclusive"):
            if key > upper_key:
                return False
        elif key >= upper_key:
            return False
    return True


# ---------------------------------------------------------------------------
# Contract classification and version selection
# ---------------------------------------------------------------------------
def classify_nonreproducible(row) -> "str | None":
    """Return a REASON_TEXT code when the row cannot be reproduced, else None."""
    blob = " ".join(
        str(row.get(field) or "")
        for field in ("category", "affected", "range_display", "title")
    ).lower()
    if row.get("category") == "dependency":
        return "dependency"
    if any(marker in blob for marker in COMPONENT_MARKERS):
        return "component"
    if any(word in blob for word in COMPONENT_WORDS):
        return "component"
    if server_branches(row) is None:
        return "no-range"
    return None


def select_versions(row):
    """Derive vulnerable/patched image tags for a reproducible matrix row."""
    cve = str(row.get("cve") or "")
    if cve in LAB_PINNED_TAGS and row.get("lab_verified"):
        vulnerable, patched = LAB_PINNED_TAGS[cve]
        return {
            "reproducible": True,
            "vulnerable": vulnerable,
            "patched": patched,
            "patched_basis": "lab-pinned",
            "vulnerable_basis": "lab-pinned",
            "branch": None,
        }
    reason = classify_nonreproducible(row)
    if reason:
        return {"reproducible": False, "reason": reason}
    branches = server_branches(row)
    if branches is None:
        return {"reproducible": False, "reason": "no-range"}

    chosen = None
    if row.get("lab_verified"):
        match = re.search(r"Keycloak\s+(\d+\.\d+\.\d+)", row.get("lab_note") or "")
        if match and match.group(1) in TAG_SET:
            lab_version = match.group(1)
            for branch in branches:
                if branch_contains(branch, lab_version):
                    chosen = (branch, lab_version, "lab-verified")
                    break

    if chosen is None:
        candidates = []
        for branch in branches:
            if branch.get("upper") is None:
                continue
            inside = [tag for tag in _SORTED_TAGS if branch_contains(branch, tag)]
            if inside:
                candidates.append((branch, inside[-1]))
        if not candidates:
            return {"reproducible": False, "reason": "no-vulnerable-tag"}
        candidates.sort(key=lambda item: version_key(item[0]["upper"]))
        branch, vulnerable = candidates[-1]
        chosen = (branch, vulnerable, "derived")

    branch, vulnerable, vulnerable_basis = chosen
    upper = branch.get("upper")

    def affected(version):
        return any(branch_contains(candidate, version) for candidate in branches)

    patched = None
    patched_basis = None
    if (
        upper is not None
        and upper in TAG_SET
        and version_key(upper) > version_key(vulnerable)
        and not affected(upper)
    ):
        patched = upper
        patched_basis = "explicit"
    else:
        above = [
            tag
            for tag in _SORTED_TAGS
            if version_key(tag) > version_key(vulnerable)
            and (upper is None or version_key(tag) > version_key(upper))
            and not affected(tag)
        ]
        if not above:
            return {"reproducible": False, "reason": "no-patched-tag"}
        patched = above[0]
        patched_basis = "inferred"

    if version_key(patched) <= version_key(vulnerable):
        return {"reproducible": False, "reason": "no-patched-tag"}
    return {
        "reproducible": True,
        "vulnerable": vulnerable,
        "patched": patched,
        "patched_basis": patched_basis,
        "vulnerable_basis": vulnerable_basis,
        "branch": branch,
    }


# ---------------------------------------------------------------------------
# Derived playbook fields
# ---------------------------------------------------------------------------
def image_repository(version: str) -> str:
    return IMAGE_REPOSITORY


def admin_env(version: str) -> "dict[str, str]":
    key = version_key(version)
    if key is None:
        return {}
    if key >= (26, 0, 0):
        return {
            "KC_BOOTSTRAP_ADMIN_USERNAME": "admin",
            "KC_BOOTSTRAP_ADMIN_PASSWORD": "admin",
        }
    if key >= (17, 0, 0):
        return {"KEYCLOAK_ADMIN": "admin", "KEYCLOAK_ADMIN_PASSWORD": "admin"}
    # Pre-Quarkus WildFly distribution images use these bootstrap variables.
    return {"KEYCLOAK_USER": "admin", "KEYCLOAK_PASSWORD": "admin"}


def is_quarkus(version: str) -> bool:
    key = version_key(version)
    return bool(key) and key >= (17, 0, 0)


def matrix_modules(row) -> "list[str]":
    raw = (row.get("module") or "").strip()
    if raw in ("", "-", "\u2014", "—"):
        return ["core-cve-database"]
    modules = []
    for piece in re.split(r"[+,]", raw):
        piece = re.sub(r"\s*\(version\)\s*$", "", piece.strip())
        if piece and piece not in modules:
            modules.append(piece)
    return modules or ["core-cve-database"]


def dedicated_modules(row) -> "list[str]":
    return [module for module in matrix_modules(row) if module != "core-cve-database"]


def detection_command(row) -> str:
    cve = row["cve"]
    if row.get("in_db"):
        command = "./bin/keyclohack cve " + cve + " -u <target> --json"
    else:
        command = (
            "./bin/keyclohack scan -u <target> --modules core-cve-database "
            "--format console --no-banner --quiet"
        )
    # The disposable labs bootstrap admin/admin. Passing it for every detection
    # command makes version fingerprinting deterministic even when the vuln
    # itself is unauthenticated; it is a lab convenience, not an access claim.
    command += " --admin-user admin --admin-password admin"
    return command


def self_registration_required(row) -> bool:
    if row.get("auth") not in ("unauth", "user"):
        return False
    text = " ".join(
        str(row.get(field) or "")
        for field in ("title", "description", "auth_note", "notes")
    ).lower()
    return any(word in text for word in SELF_REGISTRATION_WORDS)


def requirements_notes(row, self_registration: bool) -> str:
    notes = (row.get("auth_note") or "").strip()
    if self_registration:
        extra = (
            "Realm self-registration must be enabled for this access path "
            "(the lab realm is disposable)."
        )
        notes = (notes + " " + extra).strip() if notes else extra
    if not notes:
        notes = (
            "Matrix access level: "
            + str(row.get("auth") or "unknown")
            + "; no further access preconditions are recorded."
        )
    return notes


def vulnrichment_note(record) -> str:
    if not record:
        return ""
    fields = []
    exploitation = str(record.get("ssvc_exploitation") or "").strip()
    automatable = str(record.get("ssvc_automatable") or "").strip()
    impact = str(record.get("ssvc_technical_impact") or "").strip()
    if exploitation:
        fields.append("exploitation=" + exploitation)
    if automatable:
        fields.append("automatable=" + automatable)
    if impact:
        fields.append("technical impact=" + impact)
    text = "CISA Vulnrichment SSVC: " + ", ".join(fields) if fields else ""
    kev = "KEV=yes" if record.get("kev") else "KEV=no"
    text = (text + "; " + kev) if text else "CISA Vulnrichment: " + kev
    return text + "."


def build_playbook(row, selection, vulnrichment_record):
    cve = row["cve"]
    reproducible = bool(selection.get("reproducible"))
    access = str(row.get("auth") or "unknown")
    if access not in ("unauth", "user", "admin", "unknown"):
        access = "unknown"
    severity = str(row.get("severity") or "info").lower()
    if severity not in ("critical", "high", "medium", "low", "info"):
        severity = "info"
    title = " ".join(str(row.get("title") or cve).split())
    modules = matrix_modules(row)
    dedicated = dedicated_modules(row)
    command = detection_command(row)
    lab_verified = bool(row.get("lab_verified"))
    self_registration = self_registration_required(row)

    detection_available = bool(row.get("db_effective")) or bool(dedicated)
    if not reproducible:
        vulnerable_expect = "manual"
        patched_expect = "manual"
    else:
        vulnerable_expect = "finding" if detection_available else "manual"
        patched_expect = (
            "no_finding"
            if detection_available and selection.get("patched_basis") in ("explicit", "lab-pinned")
            else "manual"
        )

    version_basis_parts = []
    if reproducible:
        vulnerable = selection["vulnerable"]
        patched = selection["patched"]
        range_display = " ".join(str(row.get("range_display") or "").split())
        version_basis_parts.append("matrix affected range: " + range_display)
        if selection.get("vulnerable_basis") in ("lab-verified", "lab-pinned"):
            evidence = row.get("lab_evidence") or "research/cve lab note"
            if selection.get("vulnerable_basis") == "lab-pinned":
                version_basis_parts.append(
                    "vulnerable " + vulnerable + " and patched " + patched
                    + ": lab-pinned builds documented in " + evidence
                    + "; patched " + patched + " published after the pinned registry snapshot"
                )
            else:
                version_basis_parts.append(
                    "vulnerable " + vulnerable + ": lab-verified build documented in " + evidence
                )
        else:
            version_basis_parts.append(
                "vulnerable " + vulnerable + ": highest pinned Keycloak image tag inside the affected range"
            )
        if selection.get("patched_basis") == "explicit":
            version_basis_parts.append(
                "patched " + patched + ": published fix upper bound from the matrix range"
            )
        elif selection.get("patched_basis") == "lab-pinned":
            pass  # already described in the lab-pinned version_basis text above
        else:
            branch = selection["branch"]
            if branch.get("upper_inclusive", False):
                version_basis_parts.append(
                    "patched " + patched + ": next published tag above the last affected version "
                    + str(branch.get("upper"))
                    + " (the matrix gives no published exclusive fix tag, so the patched expectation is manual)"
                )
            else:
                requested_fix = branch.get("upper") or "the next release line"
                version_basis_parts.append(
                    "patched " + patched + ": next published tag above the requested fix "
                    + str(requested_fix)
                    + " (that fix tag is not in the pinned registry snapshot, so the patched expectation is manual)"
                )
        version_basis_parts.append(
            "image tags pinned from the " + SNAPSHOT_DATE + " " + IMAGE_REPOSITORY + " snapshot"
        )
        version_basis = "; ".join(version_basis_parts) + "."
    else:
        version_basis = (
            "not reproducible: " + REASON_TEXT[selection["reason"]]
            + ". No Keycloak-server version or image tag is claimed."
        )

    if reproducible:
        vulnerable = selection["vulnerable"]
        patched = selection["patched"]
        docker_block = {
            "vulnerable": {
                "image": image_repository(vulnerable),
                "version": vulnerable,
                "port": VULNERABLE_PORT,
                "env": admin_env(vulnerable),
            },
            "patched": {
                "image": image_repository(patched),
                "version": patched,
                "port": PATCHED_PORT,
                "env": admin_env(patched),
            },
            "compose_file": "docker-compose.yml",
        }
    else:
        docker_block = {
            "vulnerable": {"image": "n/a", "version": "n/a", "port": VULNERABLE_PORT, "env": {}},
            "patched": {"image": "n/a", "version": "n/a", "port": PATCHED_PORT, "env": {}},
            "compose_file": "docker-compose.yml",
        }

    detection_notes_parts = [
        "Safe detection only: version correlation and/or the matrix dedicated safe check; "
        "no exploit payload is sent and no account state is changed."
    ]
    if dedicated:
        detection_notes_parts.append(
            "Matrix dedicated module(s): " + ", ".join(dedicated) + "."
        )
    if access == "admin":
        detection_notes_parts.append(
            "Requires admin access; the command passes the local lab bootstrap credentials "
            "(admin/admin) and must only be pointed at the disposable lab."
        )
    elif access == "user":
        detection_notes_parts.append(
            "Requires an authenticated user context for manual confirmation; --self creates a "
            "temporary user (state-changing) and must not be used outside a disposable lab."
        )
    elif access == "unauth":
        detection_notes_parts.append("No authentication is required for the check.")
    else:
        detection_notes_parts.append(
            "The matrix does not state the required access level (unknown)."
        )
    if reproducible and not row.get("db_effective") and not dedicated:
        detection_notes_parts.append(
            "The embedded advisory DB has no version range for this row, so the expected "
            "results are manual."
        )
    if reproducible and selection.get("patched_basis") == "inferred":
        detection_notes_parts.append(
            "The patched expectation is manual: the matrix fix version has no published image "
            "tag, so the next published tag above it is pinned as a candidate negative control."
        )
    if access != "admin":
        detection_notes_parts.append(
            "The lab command passes the disposable lab's bootstrap admin credentials so version "
            "fingerprinting is deterministic; this is not an access requirement for exploiting the CVE. "
            "On a real target, unauthenticated version fingerprinting is best-effort and may return unknown."
        )
    if lab_verified:
        detection_notes_parts.append("Lab verified: " + str(row.get("lab_note") or "").strip())
    if not reproducible:
        detection_notes_parts.append(
            "No Docker lab is generated for this row, so both expectations are manual."
        )
    detection_notes = " ".join(part.strip() for part in detection_notes_parts if part.strip())

    setup = []
    if reproducible:
        setup.append("Build the scanner once with make build (the detection command uses ./bin/keyclohack).")
        setup.append("From this folder, start the lab with docker compose up -d.")
        setup.append(
            "Wait until the vulnerable and patched Keycloak containers answer on host ports "
            + str(VULNERABLE_PORT) + " and " + str(PATCHED_PORT) + "."
        )
        if not is_quarkus(selection["vulnerable"]):
            setup.append(
                "This lab pins a pre-Quarkus WildFly distribution image: the container boots "
                "Keycloak directly (no start-dev command) and bootstraps the admin from "
                "KEYCLOAK_USER/KEYCLOAK_PASSWORD."
            )
        if access == "admin":
            setup.append(
                "The compose file bootstraps the local admin account as admin/admin (lab only)."
            )
        setup.append(
            "Run the detection command twice, replacing <target> with the local base URL of "
            "each service (vulnerable first, then patched)."
        )
    else:
        setup.append("No Docker lab is generated: the matrix has no usable Keycloak-server version range for this CVE.")
        setup.append(
            "Run the detection command against an environment that actually contains the "
            "affected component, if one is available."
        )
        setup.append("Record the observed result manually; both expectations are marked manual.")

    notes_parts = []
    if row.get("lab_verified") and row.get("lab_note"):
        notes_parts.append("Lab: " + str(row["lab_note"]).strip())
    if row.get("notes"):
        notes_parts.append(str(row["notes"]).strip())
    vuln_note = vulnrichment_note(vulnrichment_record)
    if vuln_note:
        notes_parts.append(vuln_note)
    if not notes_parts:
        notes_parts.append(
            "Generated from the reports/cve-matrix.json row; no additional notes were recorded."
        )
    notes = " ".join(part for part in notes_parts if part)

    references = []
    for url in list(row.get("source_urls") or ()) + [
        row.get("vulnrichment_url"),
        row.get("poc_url"),
    ]:
        url = str(url or "").strip()
        if url and url not in references:
            references.append(url)

    return {
        "schema_version": SCHEMA_VERSION,
        "cve": cve,
        "title": title,
        "severity": severity,
        "access": access,
        "reproducible": reproducible,
        "version_basis": version_basis,
        "docker": docker_block,
        "requirements": {
            "admin": access == "admin",
            "user": access == "user",
            "self_registration": self_registration,
            "notes": requirements_notes(row, self_registration),
        },
        "setup": setup,
        "detection": {
            "modules": modules,
            "command": command,
            "vulnerable_expect": vulnerable_expect,
            "patched_expect": patched_expect,
            "safe": True,
            "notes": detection_notes,
            "lab_verified": lab_verified,
        },
        "notes": notes,
        "references": references,
    }


# ---------------------------------------------------------------------------
# YAML rendering (deterministic, no external dependency)
# ---------------------------------------------------------------------------
def yaml_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(str(value), ensure_ascii=False)


def render_playbook(entry) -> str:
    docker = entry["docker"]
    lines = [
        "# Generated by scripts/generate-playbooks.py from reports/cve-matrix.json",
        "# and research/cve/vulnrichment.json. Do not edit by hand; regenerate instead.",
        "schema_version: " + yaml_scalar(entry["schema_version"]),
        "cve: " + yaml_scalar(entry["cve"]),
        "title: " + yaml_scalar(entry["title"]),
        "severity: " + yaml_scalar(entry["severity"]),
        "access: " + yaml_scalar(entry["access"]),
        "reproducible: " + yaml_scalar(entry["reproducible"]),
        "version_basis: " + yaml_scalar(entry["version_basis"]),
        "docker:",
    ]
    for name in ("vulnerable", "patched"):
        service = docker[name]
        lines.append("  " + name + ":")
        lines.append("    image: " + yaml_scalar(service["image"]))
        lines.append("    version: " + yaml_scalar(service["version"]))
        lines.append("    port: " + yaml_scalar(service["port"]))
        if service["env"]:
            lines.append("    env:")
            for key, value in service["env"].items():
                lines.append("      " + key + ": " + yaml_scalar(value))
        else:
            lines.append("    env: {}")
    lines.append("  compose_file: " + yaml_scalar(docker["compose_file"]))
    requirements = entry["requirements"]
    lines.append("requirements:")
    lines.append("  admin: " + yaml_scalar(requirements["admin"]))
    lines.append("  user: " + yaml_scalar(requirements["user"]))
    lines.append("  self_registration: " + yaml_scalar(requirements["self_registration"]))
    lines.append("  notes: " + yaml_scalar(requirements["notes"]))
    lines.append("setup:")
    for step in entry["setup"]:
        lines.append("  - " + yaml_scalar(step))
    detection = entry["detection"]
    lines.append("detection:")
    lines.append("  modules:")
    for module in detection["modules"]:
        lines.append("    - " + yaml_scalar(module))
    lines.append("  command: " + yaml_scalar(detection["command"]))
    lines.append("  vulnerable_expect: " + yaml_scalar(detection["vulnerable_expect"]))
    lines.append("  patched_expect: " + yaml_scalar(detection["patched_expect"]))
    lines.append("  safe: " + yaml_scalar(detection["safe"]))
    lines.append("  notes: " + yaml_scalar(detection["notes"]))
    lines.append("  lab_verified: " + yaml_scalar(detection["lab_verified"]))
    lines.append("notes: " + yaml_scalar(entry["notes"]))
    if entry["references"]:
        lines.append("references:")
        for reference in entry["references"]:
            lines.append("  - " + yaml_scalar(reference))
    else:
        lines.append("references: []")
    return "\n".join(lines) + "\n"


def _comment(text: str) -> str:
    return " ".join(str(text).split())


def render_compose(row, selection) -> str:
    cve = row["cve"]
    range_display = _comment(row.get("range_display") or "")
    if not selection.get("reproducible"):
        reason = _comment(REASON_TEXT[selection["reason"]])
        return "\n".join(
            [
                "# NON-REPRODUCIBLE PLAYBOOK - generated by scripts/generate-playbooks.py.",
                "# CVE: " + cve,
                "# Reason: " + reason + ".",
                "# No Keycloak image tag or Keycloak-server version is claimed for this CVE.",
                "# This file intentionally defines no services; do not start it.",
                "x-non-reproducible: true",
                "x-non-reproducible-reason: " + json.dumps(reason + ".", ensure_ascii=False),
                "services: {}",
                "",
            ]
        )
    vulnerable = selection["vulnerable"]
    patched = selection["patched"]
    lines = [
        "# Generated by scripts/generate-playbooks.py. Do not edit by hand; regenerate instead.",
        "# CVE: " + cve,
        "# Matrix affected range: " + range_display,
        "# Vulnerable: " + IMAGE_REPOSITORY + ":" + vulnerable,
        "# Patched: " + IMAGE_REPOSITORY + ":" + patched
        + (" (published fix upper bound)" if selection.get("patched_basis") == "explicit"
           else " (lab-pinned fix release, verified in the lab)" if selection.get("patched_basis") == "lab-pinned"
           else " (next published tag above the unavailable fix tag; negative-control candidate)"),
        "services:",
    ]
    for name, version, host_port in (
        ("vulnerable", vulnerable, VULNERABLE_PORT),
        ("patched", patched, PATCHED_PORT),
    ):
        lines.append("  " + name + ":")
        lines.append("    image: " + yaml_scalar(IMAGE_REPOSITORY + ":" + version))
        if is_quarkus(version):
            lines.append("    command: start-dev")
        lines.append("    ports:")
        lines.append("      - " + yaml_scalar(str(host_port) + ":" + str(CONTAINER_PORT)))
        lines.append("    environment:")
        for key, value in admin_env(version).items():
            lines.append("      " + key + ": " + yaml_scalar(value))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Corpus assembly
# ---------------------------------------------------------------------------
def load_matrix() -> "dict[str, dict]":
    data = json.loads(MATRIX_PATH.read_text())
    rows = data.get("rows") or []
    if data.get("count") != len(rows):
        raise SystemExit(
            "matrix count mismatch: header says " + str(data.get("count")) + ", rows " + str(len(rows))
        )
    matrix = {}
    for row in rows:
        cve = str(row.get("cve") or "").strip().upper()
        if not CVE_RE.match(cve):
            raise SystemExit("matrix row has invalid CVE id: " + repr(row.get("cve")))
        if cve in matrix:
            raise SystemExit("duplicate CVE in matrix: " + cve)
        matrix[cve] = row
    return matrix


def load_vulnrichment() -> dict:
    if not VULNRICHMENT_PATH.exists():
        return {}
    try:
        data = json.loads(VULNRICHMENT_PATH.read_text())
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def build_corpus(matrix: "dict[str, dict]", vulnrichment: dict) -> "dict[str, str]":
    """Return {relative POSIX path: file content} for the whole corpus."""
    corpus = {}
    rows = [matrix[cve] for cve in sorted(matrix, key=lambda value: _sort_cve(value))]
    for row in rows:
        cve = row["cve"]
        selection = select_versions(row)
        record = vulnrichment.get(cve)
        playbook = build_playbook(row, selection, record)
        corpus["playbooks/" + cve + "/playbook.yaml"] = render_playbook(playbook)
        corpus["playbooks/" + cve + "/docker-compose.yml"] = render_compose(row, selection)
    return corpus


def _sort_cve(cve: str):
    year, number = cve.split("-")[1], cve.split("-")[2]
    return (-int(year), -int(number))


def corpus_counts(matrix, vulnrichment) -> dict:
    counts = {
        "cvEs": 0,
        "reproducible": 0,
        "non_reproducible": 0,
        "dedicated": 0,
        "db_effective": 0,
        "lab_verified": 0,
        "reasons": {},
    }
    for row in matrix.values():
        counts["cvEs"] += 1
        selection = select_versions(row)
        if selection.get("reproducible"):
            counts["reproducible"] += 1
        else:
            counts["non_reproducible"] += 1
            reason = selection.get("reason", "unknown")
            counts["reasons"][reason] = counts["reasons"].get(reason, 0) + 1
        if row.get("dedicated"):
            counts["dedicated"] += 1
        if row.get("db_effective"):
            counts["db_effective"] += 1
        if row.get("lab_verified"):
            counts["lab_verified"] += 1
    return counts


def write_corpus(corpus: "dict[str, str]") -> list:
    written = []
    playbooks_dir = PLAYBOOKS_DIR
    playbooks_dir.mkdir(parents=True, exist_ok=True)
    expected_dirs = {path.split("/")[1] for path in corpus}
    for child in sorted(playbooks_dir.iterdir()):
        if not child.is_dir() or not CVE_RE.match(child.name):
            continue
        if child.name not in expected_dirs:
            shutil.rmtree(child)
    for relative_path in sorted(corpus):
        target = ROOT / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        content = corpus[relative_path]
        if target.exists() and target.read_text() == content:
            continue
        target.write_text(content)
        written.append(relative_path)
    return written


def check_corpus(corpus: "dict[str, str]") -> list:
    problems = []
    expected_dirs = {path.split("/")[1] for path in corpus}
    if PLAYBOOKS_DIR.exists():
        for child in sorted(PLAYBOOKS_DIR.iterdir()):
            if child.is_dir() and CVE_RE.match(child.name) and child.name not in expected_dirs:
                problems.append("stale playbook folder: " + child.name)
    for relative_path in sorted(corpus):
        target = ROOT / relative_path
        if not target.exists():
            problems.append("missing file: " + relative_path)
        elif target.read_text() != corpus[relative_path]:
            problems.append("content drift: " + relative_path)
    for child in sorted(PLAYBOOKS_DIR.glob("CVE-*")):
        for name in ("playbook.yaml", "docker-compose.yml"):
            if not (child / name).exists():
                problems.append("missing file: " + child.name + "/" + name)
    return problems


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify that the committed playbooks match the generator output instead of writing",
    )
    parser.add_argument("--quiet", action="store_true", help="only print the summary")
    args = parser.parse_args(argv)

    matrix = load_matrix()
    vulnrichment = load_vulnrichment()
    corpus = build_corpus(matrix, vulnrichment)
    counts = corpus_counts(matrix, vulnrichment)

    if args.check:
        problems = check_corpus(corpus)
        if problems:
            print("playbook corpus is out of date or corrupt:", file=sys.stderr)
            for problem in problems[:40]:
                print("  " + problem, file=sys.stderr)
            return 1
        print(
            "playbook corpus is up to date: "
            + str(counts["cvEs"]) + " playbooks ("
            + str(counts["reproducible"]) + " reproducible, "
            + str(counts["non_reproducible"]) + " non-reproducible)"
        )
        return 0

    written = write_corpus(corpus)
    if not args.quiet:
        print("wrote " + str(len(written)) + " changed file(s) under " + str(PLAYBOOKS_DIR.relative_to(ROOT)))
    reason_summary = ", ".join(
        key + "=" + str(value) for key, value in sorted(counts["reasons"].items())
    )
    print(
        "generated playbooks: "
        + str(counts["cvEs"]) + " folders, "
        + str(2 * counts["cvEs"]) + " files; reproducible="
        + str(counts["reproducible"]) + ", non-reproducible="
        + str(counts["non_reproducible"])
        + (" (" + reason_summary + ")" if reason_summary else "")
        + "; dedicated-check rows=" + str(counts["dedicated"])
        + ", db_effective=" + str(counts["db_effective"])
        + ", lab_verified=" + str(counts["lab_verified"])
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
