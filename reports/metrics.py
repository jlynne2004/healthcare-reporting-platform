from collections import defaultdict


def compute_metrics(records: list[dict]) -> dict:
    total       = len(records)
    if total == 0:
        return {}

    by_status   = defaultdict(int)
    by_dept     = defaultdict(lambda: {"total": 0, "completed": 0, "no_show": 0, "cancelled": 0, "wait": []})
    by_type     = defaultdict(int)
    waits       = []

    for r in records:
        status = r.get("status", "Unknown")
        by_status[status] += 1

        dept = r.get("department")
        if dept:
            by_dept[dept]["total"] += 1
            if status == "Completed":  by_dept[dept]["completed"]  += 1
            if status == "No Show":    by_dept[dept]["no_show"]    += 1
            if status == "Cancelled":  by_dept[dept]["cancelled"]  += 1

        wm = r.get("wait_minutes")
        if wm:
            waits.append(wm)
            if dept:
                by_dept[dept]["wait"].append(wm)

        atype = r.get("appt_type")
        if atype:
            by_type[atype] += 1

    avg_wait = round(sum(waits) / len(waits), 1) if waits else 0
    max_wait = max(waits) if waits else 0

    flagged  = sum(1 for r in records if r.get("dq_flags"))

    dept_summary = {}
    for dept, d in by_dept.items():
        avg_w = round(sum(d["wait"]) / len(d["wait"]), 1) if d["wait"] else 0
        util  = round(d["completed"] / d["total"] * 100, 1) if d["total"] else 0
        dept_summary[dept] = {
            "total":     d["total"],
            "completed": d["completed"],
            "no_show":   d["no_show"],
            "cancelled": d["cancelled"],
            "avg_wait":  avg_w,
            "util_pct":  util,
        }

    return {
        "total":        total,
        "by_status":    dict(by_status),
        "completed":    by_status.get("Completed", 0),
        "scheduled":    by_status.get("Scheduled", 0),
        "checked_in":   by_status.get("Checked In", 0),
        "in_progress":  by_status.get("In Progress", 0),
        "no_show":      by_status.get("No Show", 0),
        "cancelled":    by_status.get("Cancelled", 0),
        "avg_wait":     avg_wait,
        "max_wait":     max_wait,
        "flagged":      flagged,
        "by_dept":      dept_summary,
        "by_type":      dict(by_type),
    }
