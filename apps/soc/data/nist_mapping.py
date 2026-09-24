"""NIST SP 800-53 to NIST SP 800-171 control mapping.

Source: NIST SP 800-171 Rev 2, Appendix D ("Mapping Tables").
Every entry below is traced to a specific row in Tables D-1 through D-14
of the official publication. This is a reverse mapping — Appendix D maps
800-171 requirements to 800-53 controls, and we invert it so Wazuh SCA
findings (which carry 800-53 tags) can be matched to 800-171 controls.

Wazuh SCA policies emit compliance tags in the form "IA-5 (1)" — with a
space before the parentheses. The lookup normalizes whitespace so both
"IA-5(1)" and "IA-5 (1)" resolve correctly.

IMPORTANT: This table has been verified against the primary source
(NIST SP 800-171 Rev 2, Appendix D), but the output of the drift
detection feature has not been reviewed by a CMMC Registered
Practitioner. Before relying on drift output for contractual purposes,
have the mapping reviewed by a qualified professional.
"""

import re

# Reverse of Appendix D, Tables D-1 through D-14.
# Only controls that appear in a Wazuh SCA policy are listed. If a Wazuh
# policy emits a tag not present here, the drift lookup returns no match
# and the check is ignored — it will not produce a false positive.
NIST_800_53_TO_800_171 = {
    # ---- Table D-1: Access Control ----
    "AC-2": ["3.1.1"],
    "AC-3": ["3.1.2"],
    "AC-4": ["3.1.3"],
    "AC-5": ["3.1.4"],
    "AC-6": ["3.1.5"],
    "AC-6(1)": ["3.1.5"],
    "AC-6(2)": ["3.1.6"],
    "AC-6(5)": ["3.1.5"],
    "AC-6(9)": ["3.1.7"],
    "AC-6(10)": ["3.1.7"],
    "AC-7": ["3.1.8"],
    "AC-8": ["3.1.9"],
    "AC-11": ["3.1.10"],
    "AC-11(1)": ["3.1.10"],
    "AC-12": ["3.1.11"],
    "AC-17": ["3.1.2"],
    "AC-17(1)": ["3.1.12"],
    "AC-17(2)": ["3.1.13"],
    "AC-17(3)": ["3.1.14"],
    "AC-17(4)": ["3.1.15"],
    "AC-18": ["3.1.16"],
    "AC-18(1)": ["3.1.17"],
    "AC-19": ["3.1.18"],
    "AC-19(5)": ["3.1.19"],
    "AC-20": ["3.1.20"],
    "AC-20(1)": ["3.1.20"],
    "AC-20(2)": ["3.1.21"],
    "AC-22": ["3.1.22"],

    # ---- Table D-2: Awareness and Training ----
    "AT-2": ["3.2.1"],
    "AT-2(2)": ["3.2.3"],
    "AT-3": ["3.2.1", "3.2.2"],

    # ---- Table D-3: Audit and Accountability ----
    "AU-2": ["3.3.1"],
    "AU-2(3)": ["3.3.3"],
    "AU-3": ["3.3.1"],
    "AU-3(1)": ["3.3.1"],
    "AU-5": ["3.3.4"],
    "AU-6": ["3.3.2"],
    "AU-6(3)": ["3.3.5"],
    "AU-7": ["3.3.6"],
    "AU-8": ["3.3.7"],
    "AU-8(1)": ["3.3.7"],
    "AU-9": ["3.3.8"],
    "AU-9(4)": ["3.3.9"],
    "AU-11": ["3.3.2"],
    "AU-12": ["3.3.2"],

    # ---- Table D-4: Configuration Management ----
    "CM-2": ["3.4.1"],
    "CM-3": ["3.4.3"],
    "CM-4": ["3.4.4"],
    "CM-5": ["3.4.5"],
    "CM-6": ["3.4.1", "3.4.2"],
    "CM-7": ["3.4.6"],
    "CM-7(1)": ["3.4.7"],
    "CM-7(2)": ["3.4.7"],
    "CM-7(4)": ["3.4.8"],
    "CM-7(5)": ["3.4.8"],
    "CM-8": ["3.4.1"],
    "CM-8(1)": ["3.4.1"],
    "CM-11": ["3.4.9"],

    # ---- Table D-5: Identification and Authentication ----
    "IA-2": ["3.5.1"],
    "IA-2(1)": ["3.5.3"],
    "IA-2(2)": ["3.5.3"],
    "IA-2(3)": ["3.5.3"],
    "IA-2(8)": ["3.5.4"],
    "IA-2(9)": ["3.5.4"],
    "IA-3": ["3.5.2"],
    "IA-4": ["3.5.5", "3.5.6"],
    "IA-5": ["3.5.2"],
    "IA-5(1)": ["3.5.7", "3.5.8", "3.5.9", "3.5.10"],
    "IA-6": ["3.5.11"],

    # ---- Table D-6: Incident Response ----
    "IR-2": ["3.6.1"],
    "IR-3": ["3.6.3"],
    "IR-4": ["3.6.1"],
    "IR-5": ["3.6.2"],
    "IR-6": ["3.6.2"],
    "IR-7": ["3.6.2"],

    # ---- Table D-7: Maintenance ----
    "MA-2": ["3.7.1", "3.7.3"],
    "MA-3": ["3.7.2"],
    "MA-3(1)": ["3.7.2"],
    "MA-3(2)": ["3.7.2", "3.7.4"],
    "MA-4": ["3.7.5"],
    "MA-5": ["3.7.6"],

    # ---- Table D-8: Media Protection ----
    "MP-2": ["3.8.1"],
    "MP-3": ["3.8.4"],
    "MP-4": ["3.8.2"],
    "MP-5": ["3.8.5"],
    "MP-5(4)": ["3.8.6"],
    "MP-6": ["3.8.3"],
    "MP-7": ["3.8.7"],
    "MP-7(1)": ["3.8.8"],
    "CP-9": ["3.8.9"],

    # ---- Table D-9: Personnel Security ----
    "PS-3": ["3.9.1"],
    "PS-4": ["3.9.1"],
    "PS-5": ["3.9.2"],

    # ---- Table D-10: Physical Protection ----
    "PE-2": ["3.10.1"],
    "PE-3": ["3.10.3"],
    "PE-4": ["3.10.1"],
    "PE-5": ["3.10.1"],
    "PE-6": ["3.10.2"],
    "PE-17": ["3.10.6"],

    # ---- Table D-11: Risk Assessment ----
    "RA-3": ["3.11.1"],
    "RA-5": ["3.11.2", "3.11.3"],
    "RA-5(5)": ["3.11.2"],

    # ---- Table D-12: Security Assessment ----
    "CA-2": ["3.12.1"],
    "CA-5": ["3.12.2"],
    "CA-7": ["3.12.2"],
    "PL-2": ["3.12.2"],

    # ---- Table D-13: System and Communications Protection ----
    "SA-8": ["3.13.2"],
    "SC-2": ["3.13.3"],
    "SC-4": ["3.13.4"],
    "SC-7": ["3.13.1", "3.13.5"],
    "SC-7(5)": ["3.13.6"],
    "SC-7(7)": ["3.13.7"],
    "SC-8": ["3.13.8"],
    "SC-8(1)": ["3.13.8"],
    "SC-10": ["3.13.9"],
    "SC-12": ["3.13.10"],
    "SC-13": ["3.13.11"],
    "SC-15": ["3.13.12"],
    "SC-18": ["3.13.13"],
    "SC-19": ["3.13.14"],
    "SC-23": ["3.13.15"],
    "SC-28": ["3.13.16"],

    # ---- Table D-14: System and Information Integrity ----
    "SI-2": ["3.14.1"],
    "SI-3": ["3.14.2", "3.14.4", "3.14.5"],
    "SI-4": ["3.14.6", "3.14.7"],
    "SI-4(4)": ["3.14.6"],
    "SI-5": ["3.14.3"],
}


_WS = re.compile(r"\s+")


def _normalize(control):
    """Wazuh emits 'IA-5 (1)' with a space. Normalize to 'IA-5(1)'."""
    return _WS.sub("", (control or "").strip()).upper()


# Build a normalized lookup so both "IA-5(1)" and "IA-5 (1)" resolve.
_NORMALIZED_MAP = {_normalize(k): v for k, v in NIST_800_53_TO_800_171.items()}


def map_800_53_to_800_171(controls):
    """Given a list of 800-53 control identifiers, return the sorted set of
    800-171 control IDs they map to.

    Controls with no entry in the table are silently ignored — a Wazuh
    check that carries only unmappable tags will not produce drift.
    """
    out = set()
    for c in controls:
        mapped = _NORMALIZED_MAP.get(_normalize(c))
        if mapped:
            out.update(mapped)
    return sorted(out)
