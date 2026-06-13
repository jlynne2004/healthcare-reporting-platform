import random
from datetime import datetime, timedelta
from faker import Faker

fake = Faker()
random.seed(42)

DEPARTMENTS = ["Cardiology", "Orthopedics", "Neurology", "Oncology", "Primary Care"]
PROVIDERS = {
    "Cardiology":   ["Dr. Alvarez", "Dr. Patel"],
    "Orthopedics":  ["Dr. Nguyen", "Dr. Kim"],
    "Neurology":    ["Dr. Robinson", "Dr. Hassan"],
    "Oncology":     ["Dr. Fischer", "Dr. Okonkwo"],
    "Primary Care": ["Dr. Sharma", "Dr. Chen"],
}
STATUS_OPTS = ["Scheduled", "Checked In", "In Progress", "Completed", "No Show", "Cancelled"]
APPT_TYPES  = ["New Patient", "Follow-Up", "Consultation", "Procedure", "Telehealth"]

def random_appt_dt():
    base = datetime.now().replace(hour=8, minute=0, second=0, microsecond=0)
    return base + timedelta(
        days=random.randint(-30, 7),
        hours=random.randint(0, 9),
        minutes=random.choice([0, 15, 30, 45])
    )

def generate_records(n=200):
    records = []
    for i in range(n):
        dept = random.choice(DEPARTMENTS)
        prov = random.choice(PROVIDERS[dept])
        appt = random_appt_dt()
        dob  = fake.date_of_birth(minimum_age=18, maximum_age=90)

        rec = {
            "id":            i + 1,
            "mrn":           f"MRN{random.randint(100000, 999999)}",
            "patient_name":  fake.name(),
            "dob":           dob.strftime("%Y-%m-%d"),
            "ssn_partial":   f"***-**-{random.randint(1000, 9999)}",
            "appt_datetime": appt.strftime("%Y-%m-%d %H:%M"),
            "department":    dept,
            "provider":      prov,
            "appt_type":     random.choice(APPT_TYPES),
            "status":        random.choice(STATUS_OPTS),
            "wait_minutes":  random.randint(5, 90),
            "insurance_id":  f"INS{random.randint(10000, 99999)}",
            "phone":         fake.phone_number(),
            "dq_flags":      [],
            "_dirty_type":   None,
        }

        # Inject dirty data ~15%
        if random.random() < 0.15:
            issue = random.choice([
                "missing_mrn", "missing_dob", "missing_appt",
                "exposed_ssn", "bad_dob_format", "dup_seed"
            ])
            rec["_dirty_type"] = issue
            if issue == "missing_mrn":
                rec["mrn"] = ""
            elif issue == "missing_dob":
                rec["dob"] = ""
            elif issue == "missing_appt":
                rec["appt_datetime"] = ""
            elif issue == "exposed_ssn":
                rec["ssn_partial"] = f"{random.randint(100,999)}-{random.randint(10,99)}-{random.randint(1000,9999)}"
            elif issue == "bad_dob_format":
                rec["dob"] = f"{random.randint(1,13)}/{random.randint(1,45)}/{'9' * 4}"

        records.append(rec)

    # Force ~6 true duplicates
    dup_seeds = [r for r in records if r["_dirty_type"] == "dup_seed"]
    for r in dup_seeds[:6]:
        clone = dict(r)
        clone["id"] = len(records) + 1
        try:
            new_dt = datetime.strptime(r["appt_datetime"], "%Y-%m-%d %H:%M") + timedelta(hours=1)
            clone["appt_datetime"] = new_dt.strftime("%Y-%m-%d %H:%M")
        except Exception:
            pass
        clone["_dirty_type"] = "duplicate"
        records.append(clone)

    return records
