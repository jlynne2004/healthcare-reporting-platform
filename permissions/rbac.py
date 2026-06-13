from config.users import ROLES, FIELD_PERMISSIONS

COLUMN_LABELS = {
    "mrn":           "MRN",
    "patient_name":  "Patient Name",
    "dob":           "Date of Birth",
    "ssn_partial":   "SSN (masked)",
    "appt_datetime": "Appointment",
    "department":    "Department",
    "provider":      "Provider",
    "appt_type":     "Appt Type",
    "status":        "Status",
    "wait_minutes":  "Wait (min)",
    "insurance_id":  "Insurance ID",
    "phone":         "Phone",
    "dq_flags":      "DQ Flags",
    "flag_count":    "Flag Count",
}


def scope_records(records: list[dict], user: dict) -> list[dict]:
    if user.get("provider"):
        return [r for r in records if r.get("provider") == user["provider"]]
    if user.get("department"):
        return [r for r in records if r.get("department") == user["department"]]
    return records


def filter_fields(records: list[dict], user: dict) -> list[dict]:
    allowed = set(FIELD_PERMISSIONS[user["role"]])
    # Always keep internal id for editing reference
    allowed.add("id")
    allowed.add("dq_flags")
    allowed.add("flag_count")
    return [{k: v for k, v in r.items() if k in allowed or k.startswith("_") is False} for r in records]


def apply_rbac(records: list[dict], user: dict) -> list[dict]:
    records = scope_records(records, user)
    records = filter_fields(records, user)
    return records


def get_role_config(user: dict) -> dict:
    return ROLES[user["role"]]


def visible_columns(user: dict) -> list[str]:
    allowed = FIELD_PERMISSIONS[user["role"]]
    return [c for c in allowed if c in COLUMN_LABELS]


def display_headers(user: dict) -> dict:
    return {c: COLUMN_LABELS[c] for c in visible_columns(user)}
