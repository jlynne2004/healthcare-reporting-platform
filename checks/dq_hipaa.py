import re
from datetime import datetime
from collections import defaultdict

SSN_FULL = re.compile(r"^\d{3}-\d{2}-\d{4}$")

FLAG_META = {
    "EXPOSED_SSN_PHI":     {"severity": "critical", "label": "Exposed SSN",          "auto_fixable": True},
    "DUPLICATE_MRN":       {"severity": "high",     "label": "Duplicate MRN",         "auto_fixable": False},
    "MISSING_MRN":         {"severity": "high",     "label": "Missing MRN",            "auto_fixable": False},
    "MISSING_DOB":         {"severity": "medium",   "label": "Missing DOB",            "auto_fixable": False},
    "MISSING_APPT_TIME":   {"severity": "medium",   "label": "Missing Appt Time",      "auto_fixable": False},
    "INVALID_DOB_FORMAT":  {"severity": "low",      "label": "Invalid DOB Format",     "auto_fixable": True},
    "INVALID_APPT_FORMAT": {"severity": "low",      "label": "Invalid Appt Format",    "auto_fixable": True},
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def mask_ssn(records: list[dict]) -> list[dict]:
    """Always runs unconditionally before any role filtering."""
    for r in records:
        raw = r.get("ssn_partial", "")
        if SSN_FULL.match(raw):
            last4 = raw.split("-")[-1]
            r["ssn_partial"] = f"***-**-{last4}"
            r["_ssn_was_exposed"] = True
    return records


def run_checks(records: list[dict]) -> list[dict]:
    mrn_index = defaultdict(list)
    for i, r in enumerate(records):
        if r.get("mrn"):
            mrn_index[r["mrn"]].append(i)

    for i, r in enumerate(records):
        flags = []

        if not r.get("mrn"):
            flags.append("MISSING_MRN")
        if not r.get("dob"):
            flags.append("MISSING_DOB")
        if not r.get("appt_datetime"):
            flags.append("MISSING_APPT_TIME")

        if r.get("dob"):
            try:
                datetime.strptime(r["dob"], "%Y-%m-%d")
            except ValueError:
                flags.append("INVALID_DOB_FORMAT")

        if r.get("appt_datetime"):
            try:
                datetime.strptime(r["appt_datetime"], "%Y-%m-%d %H:%M")
            except ValueError:
                flags.append("INVALID_APPT_FORMAT")

        if r.get("_ssn_was_exposed"):
            flags.append("EXPOSED_SSN_PHI")

        if r.get("mrn") and len(mrn_index[r["mrn"]]) > 1:
            flags.append("DUPLICATE_MRN")

        r["dq_flags"] = flags
        r["flag_count"] = len(flags)

    return records


def auto_fix(records: list[dict], change_log: list) -> list[dict]:
    """
    Apply best-practice auto-fixes for fixable flags.
    Appends each change to change_log.
    Duplicates and missing identity fields are NEVER auto-resolved.
    """
    from datetime import datetime as dt
    now = dt.now().strftime("%Y-%m-%d %H:%M:%S")

    DATE_FMTS = ["%m/%d/%Y", "%d-%m-%Y", "%m-%d-%Y", "%Y/%m/%d",
                 "%m/%d/%y", "%d/%m/%Y", "%Y%m%d"]

    for r in records:
        if not r["dq_flags"]:
            continue

        new_flags = list(r["dq_flags"])

        # ── EXPOSED_SSN_PHI ── (already masked at ingest, just clear flag)
        if "EXPOSED_SSN_PHI" in new_flags:
            new_flags.remove("EXPOSED_SSN_PHI")
            change_log.append({
                "mrn": r.get("mrn") or "N/A",
                "patient": r.get("patient_name", ""),
                "field": "ssn_partial",
                "original": "Full SSN (exposed)",
                "corrected": r["ssn_partial"],
                "rule": "SSN auto-masked — minimum necessary standard",
                "method": "auto",
                "timestamp": now,
            })

        # ── INVALID_DOB_FORMAT ──
        if "INVALID_DOB_FORMAT" in new_flags:
            raw = r.get("dob", "")
            parsed = None
            for fmt in DATE_FMTS:
                try:
                    parsed = datetime.strptime(raw, fmt).strftime("%Y-%m-%d")
                    break
                except ValueError:
                    continue
            if parsed:
                change_log.append({
                    "mrn": r.get("mrn") or "N/A",
                    "patient": r.get("patient_name", ""),
                    "field": "dob",
                    "original": raw,
                    "corrected": parsed,
                    "rule": f"Reformatted to YYYY-MM-DD (parsed from {raw})",
                    "method": "auto",
                    "timestamp": now,
                })
                r["dob"] = parsed
                new_flags.remove("INVALID_DOB_FORMAT")
            else:
                change_log.append({
                    "mrn": r.get("mrn") or "N/A",
                    "patient": r.get("patient_name", ""),
                    "field": "dob",
                    "original": raw,
                    "corrected": "UNKNOWN — quarantined",
                    "rule": "Unparseable date — set to UNKNOWN, manual review required",
                    "method": "auto",
                    "timestamp": now,
                })
                r["dob"] = "UNKNOWN"

        # ── INVALID_APPT_FORMAT ──
        if "INVALID_APPT_FORMAT" in new_flags:
            raw = r.get("appt_datetime", "")
            change_log.append({
                "mrn": r.get("mrn") or "N/A",
                "patient": r.get("patient_name", ""),
                "field": "appt_datetime",
                "original": raw,
                "corrected": "UNKNOWN — quarantined",
                "rule": "Unparseable appt datetime — quarantined for manual review",
                "method": "auto",
                "timestamp": now,
            })
            r["appt_datetime"] = "UNKNOWN"
            new_flags.remove("INVALID_APPT_FORMAT")

        # ── MISSING identity fields — quarantine, never invent ──
        for missing_flag in ("MISSING_MRN", "MISSING_DOB", "MISSING_APPT_TIME"):
            if missing_flag in new_flags:
                field_map = {
                    "MISSING_MRN":       "mrn",
                    "MISSING_DOB":       "dob",
                    "MISSING_APPT_TIME": "appt_datetime",
                }
                field = field_map[missing_flag]
                change_log.append({
                    "mrn": r.get("mrn") or "N/A",
                    "patient": r.get("patient_name", ""),
                    "field": field,
                    "original": "(empty)",
                    "corrected": "⚠ Quarantined — manual review required",
                    "rule": "Cannot auto-generate identity data — record flagged for review",
                    "method": "auto (quarantine)",
                    "timestamp": now,
                })

        r["dq_flags"] = new_flags
        r["flag_count"] = len(new_flags)

    return records


def get_flag_summary(records: list[dict]) -> dict:
    summary = defaultdict(int)
    for r in records:
        for f in r["dq_flags"]:
            summary[f] += 1
    return dict(sorted(summary.items(),
                        key=lambda x: SEVERITY_ORDER.get(FLAG_META.get(x[0], {}).get("severity", "low"), 3)))


def severity_counts(records: list[dict]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in records:
        for f in r["dq_flags"]:
            sev = FLAG_META.get(f, {}).get("severity", "low")
            counts[sev] += 1
    return counts
