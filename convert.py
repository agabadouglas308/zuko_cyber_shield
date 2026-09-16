"""
Converts data/controls.csv into data/controls.json.
Run from the project root:  python convert.py
"""
import csv
import json
from pathlib import Path

FAMILIES = {
    "AC": {"number": "3.1",  "name": "Access Control",                       "order": 1},
    "AT": {"number": "3.2",  "name": "Awareness and Training",               "order": 2},
    "AU": {"number": "3.3",  "name": "Audit and Accountability",             "order": 3},
    "CM": {"number": "3.4",  "name": "Configuration Management",             "order": 4},
    "IA": {"number": "3.5",  "name": "Identification and Authentication",    "order": 5},
    "IR": {"number": "3.6",  "name": "Incident Response",                    "order": 6},
    "MA": {"number": "3.7",  "name": "Maintenance",                          "order": 7},
    "MP": {"number": "3.8",  "name": "Media Protection",                     "order": 8},
    "PS": {"number": "3.9",  "name": "Personnel Security",                   "order": 9},
    "PE": {"number": "3.10", "name": "Physical Protection",                  "order": 10},
    "RA": {"number": "3.11", "name": "Risk Assessment",                      "order": 11},
    "CA": {"number": "3.12", "name": "Security Assessment",                  "order": 12},
    "SC": {"number": "3.13", "name": "System and Communications Protection", "order": 13},
    "SI": {"number": "3.14", "name": "System and Information Integrity",     "order": 14},
}


def parse_bool(value):
    if value is None:
        return False
    return str(value).strip().upper() in {"TRUE", "T", "YES", "Y", "1"}


def parse_int_or_none(value):
    if value is None or str(value).strip() == "":
        return None
    return int(value)


def main():
    csv_path = Path("data/controls.csv")
    json_path = Path("data/controls.json")

    if not csv_path.exists():
        raise SystemExit(f"Not found: {csv_path.resolve()}")

    with csv_path.open(newline="", encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))

    grouped = {}
    for row in rows:
        code = row["family_code"].strip().upper()
        grouped.setdefault(code, []).append(row)

    families_out = []
    for code, meta in sorted(FAMILIES.items(), key=lambda kv: kv[1]["order"]):
        controls = grouped.get(code, [])
        if not controls:
            continue
        controls_out = []
        for row in controls:
            controls_out.append({
                "control_id":        row["control_id"].strip(),
                "title":             row["title"].strip(),
                "requirement":       row["requirement"].strip(),
                "discussion":        "",
                "sprs_weight":       int(row["sprs_weight"]),
                "partial_rule":      row.get("partial_rule", "").strip(),
                "partial_deduction": parse_int_or_none(row.get("partial_deduction")),
                "cmmc_level_1":      parse_bool(row.get("cmmc_level_1")),
                "objectives":        [],
            })
        families_out.append({
            "code":   code,
            "number": meta["number"],
            "name":   meta["name"],
            "order":  meta["order"],
            "controls": controls_out,
        })

    payload = {
        "source": "NIST SP 800-171 Rev 2 + DoD NIST SP 800-171 Assessment Methodology v1.2.1",
        "families": families_out,
    }

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    total_controls = sum(len(f["controls"]) for f in families_out)
    total_weight = sum(c["sprs_weight"] for f in families_out for c in f["controls"])
    print(f"Wrote {json_path}")
    print(f"Families: {len(families_out)}  Controls: {total_controls}  Total weight: {total_weight}")


if __name__ == "__main__":
    main()