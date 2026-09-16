"""
SPRS score computation per the DoD NIST SP 800-171 Assessment Methodology.

    score = 110 - sum(weight of every requirement not fully met)
    floor = -203

Partial credit applies to exactly two controls (3.5.3 MFA, 3.13.11 FIPS).
"""

from .models import ControlResult

BASE_SCORE = 110
SCORE_FLOOR = -203

DEDUCTING_STATUSES = {ControlResult.Status.NOT_MET, ControlResult.Status.PARTIAL}


def compute_sprs_score(results):
    score = BASE_SCORE

    for result in results:
        if result.status not in DEDUCTING_STATUSES:
            continue

        if result.status == ControlResult.Status.NOT_MET:
            score -= result.control.sprs_weight
            continue

        deduction = result.control.partial_deduction
        if deduction is None:
            raise ValueError(
                f"Control {result.control.control_id} is marked PARTIAL but has "
                f"no partial_deduction configured. Refusing to guess."
            )
        score -= deduction

    return max(score, SCORE_FLOOR)


def prioritized_gaps(results):
    gaps = [r for r in results if r.status in DEDUCTING_STATUSES]
    return sorted(
        gaps,
        key=lambda r: (r.control.partial_deduction or r.control.sprs_weight),
        reverse=True,
    )