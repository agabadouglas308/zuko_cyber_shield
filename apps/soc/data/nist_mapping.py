"""NIST SP 800-53 to NIST SP 800-171 control mapping.

Source: NIST SP 800-171 Rev 2, Appendix D ("Mapping of NIST SP 800-171
Security Requirements to NIST SP 800-53 Controls").

Wazuh SCA policies ship with nist_sp_800-53 tags on each check. That tag
is the bridge to a NIST 800-171 control, because 800-171 was derived from
800-53. Every 800-53 control used here has a documented correspondence.

IMPORTANT: This table has not been reviewed by a CMMC Registered
Practitioner. The mappings below follow Appendix D, but individual entries
should be verified against the official publication before the output is
relied on for contractual purposes.
"""

NIST_800_53_TO_800_171 = {
    "AC-3": ["3.1.1", "3.1.2"],
    "AC-4": ["3.1.3"],
    "AU-2": ["3.3.1", "3.3.2"],
    "AU-3": ["3.3.1", "3.3.2"],
    "AU-4": ["3.3.1"],
    "AU-8": ["3.3.7"],
    "AU-12": ["3.3.1", "3.3.3"],
    "CM-1": ["3.4.1"],
    "CM-2": ["3.4.1", "3.4.2"],
    "CM-6": ["3.4.2"],
    "CM-7": ["3.4.6", "3.4.7", "3.4.8"],
    "CM-11": ["3.4.9"],
    "IA-5": ["3.5.1", "3.5.2", "3.5.7", "3.5.8", "3.5.9", "3.5.10"],
    "IA-5 (1)": ["3.5.7", "3.5.8", "3.5.9"],
    "IA-5(1)": ["3.5.7", "3.5.8", "3.5.9"],
    "IA-6": ["3.5.11"],
    "SC-20": ["3.13.1"],
    "SC-21": ["3.13.1"],
    "SI-3": ["3.14.1", "3.14.2", "3.14.4", "3.14.5"],
    "SI-4": ["3.14.6", "3.14.7"],
}


def map_800_53_to_800_171(controls):
    """Given a list of 800-53 control identifiers, return the set of
    800-171 control IDs they map to."""
    out = set()
    for c in controls:
        mapped = NIST_800_53_TO_800_171.get(c.strip())
        if mapped:
            out.update(mapped)
    return sorted(out)
