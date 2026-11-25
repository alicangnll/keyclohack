#!/usr/bin/env python3
"""Fetch CISA Vulnrichment ADP metadata for the CVEs in reports/cve-matrix.json.

The repository stores one CVE Record Format v5 JSON file per CVE, bucketed by
the CVE sequence number. We cache only the SSVC/KEV/CVSS/CWE fields needed by
the coverage matrix; full CISA records remain available upstream.
"""
from __future__ import annotations

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "reports/cve-matrix.json"
OUT = ROOT / "research/cve/vulnrichment.json"
RAW = "https://raw.githubusercontent.com/cisagov/vulnrichment/develop"
CVE_RE = re.compile(r"^CVE-(\d{4})-(\d+)$")


def bucket(cve: str) -> tuple[str, str] | None:
    m = CVE_RE.match(cve)
    if not m:
        return None
    year, number = m.group(1), m.group(2)
    prefix = number[:-3] if len(number) > 3 else "0"
    return year, prefix + "xxx"


def fetch(cve: str) -> tuple[str, dict | None]:
    b = bucket(cve)
    if not b:
        return cve, None
    url = f"{RAW}/{b[0]}/{b[1]}/{cve}.json"
    req = Request(url, headers={"User-Agent": "keyclohack-cve-matrix/1.0"})
    try:
        with urlopen(req, timeout=20) as resp:
            if resp.status != 200:
                return cve, None
            data = json.loads(resp.read().decode("utf-8"))
    except (HTTPError, URLError, TimeoutError, ValueError, OSError):
        return cve, None
    return cve, parse(cve, data, b)


def parse(cve: str, data: dict, b: tuple[str, str]) -> dict:
    adps = data.get("containers", {}).get("adp", []) or []
    result = {
        "present": True,
        "url": f"https://github.com/cisagov/vulnrichment/blob/develop/{b[0]}/{b[1]}/{cve}.json",
        "ssvc_exploitation": "",
        "ssvc_automatable": "",
        "ssvc_technical_impact": "",
        "ssvc_role": "",
        "ssvc_timestamp": "",
        "kev": False,
        "kev_date_added": "",
        "kev_reference": "",
        "adp_cvss": None,
        "adp_severity": "",
        "adp_cwes": [],
        "adp_providers": [],
    }
    seen_cwes = set()
    for adp in adps:
        provider = (adp.get("providerMetadata") or {}).get("shortName") or ""
        if provider:
            result["adp_providers"].append(provider)
        for metric in adp.get("metrics", []) or []:
            other = metric.get("other") or {}
            if other.get("type") == "ssvc":
                content = other.get("content") or {}
                result["ssvc_timestamp"] = content.get("timestamp", "") or result["ssvc_timestamp"]
                result["ssvc_role"] = content.get("role", "") or result["ssvc_role"]
                for option in content.get("options", []) or []:
                    for key, value in option.items():
                        low = str(key).lower()
                        if low == "exploitation":
                            result["ssvc_exploitation"] = str(value)
                        elif low == "automatable":
                            result["ssvc_automatable"] = str(value)
                        elif low == "technical impact":
                            result["ssvc_technical_impact"] = str(value)
            if other.get("type") == "kev":
                content = other.get("content") or {}
                result["kev"] = True
                result["kev_date_added"] = content.get("dateAdded", "") or result["kev_date_added"]
                result["kev_reference"] = content.get("reference", "") or result["kev_reference"]
        for metric_key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            metric = adp.get(metric_key)
            if isinstance(metric, dict) and metric.get("baseScore") is not None:
                if result["adp_cvss"] is None:
                    result["adp_cvss"] = metric.get("baseScore")
                    result["adp_severity"] = metric.get("baseSeverity", "")
        for problem in adp.get("problemTypes", []) or []:
            for desc in problem.get("descriptions", []) or []:
                cwe = desc.get("cweId") or ""
                if cwe and cwe not in seen_cwes:
                    seen_cwes.add(cwe)
                    result["adp_cwes"].append(cwe)
    result["adp_providers"] = sorted(set(result["adp_providers"]))
    return result


def main() -> int:
    matrix = json.loads(MATRIX.read_text())
    cves = [row["cve"] for row in matrix["rows"]]
    cache: dict[str, dict] = {}
    if OUT.exists():
        try:
            cache = json.loads(OUT.read_text())
        except ValueError:
            cache = {}
    todo = [cve for cve in cves if cve not in cache]
    print(f"cves={len(cves)} cached={len(cache)} fetch={len(todo)}")
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(fetch, cve): cve for cve in todo}
        for i, future in enumerate(as_completed(futures), 1):
            cve, value = future.result()
            cache[cve] = value
            if i % 25 == 0 or i == len(futures):
                print(f"fetched {i}/{len(futures)}", flush=True)
    # Keep the cache stable and only for matrix CVEs.
    ordered = {cve: cache.get(cve) for cve in sorted(cves)}
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(ordered, indent=2, sort_keys=False) + "\n")
    present = sum(1 for v in ordered.values() if v)
    print(f"wrote {OUT} present={present}/{len(ordered)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
