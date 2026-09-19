"""Derive control-level status from sub-objective results.

The user never sets Met / Not Met / Partial / N/A directly on a control that
has objectives. Instead they mark each sub-objective and the control status
is computed from those marks.

Controls without objectives fall back to the manual status field.
"""

from .models import ControlResult, ObjectiveResult


def derive_control_status(control_result):
    """Return the derived status, or None if the control has no objectives."""
    objectives = list(control_result.objective_results.all())
    if not objectives:
        return None

    results = [o.result for o in objectives]

    if any(r == ObjectiveResult.Result.NOT_ASSESSED for r in results):
        return ControlResult.Status.NOT_ASSESSED

    if all(r == ObjectiveResult.Result.NOT_APPLICABLE for r in results):
        return ControlResult.Status.NA

    control = control_result.control

    # The is_partial flag overrides the "all satisfied" shortcut. This is how
    # FIPS cryptography partial credit is expressed: the sub-objective is
    # technically satisfied (encryption is in place), but the module isn't
    # FIPS-validated, so partial credit applies.
    if any(o.is_partial for o in objectives):
        return ControlResult.Status.PARTIAL

    if all(r in (ObjectiveResult.Result.SATISFIED, ObjectiveResult.Result.NOT_APPLICABLE)
           for r in results):
        return ControlResult.Status.MET


    if control.partial_rule == "mfa":
        # The DoD methodology gives partial credit when MFA is implemented for
        # privileged/remote users but not yet for the general user base.
        # Real SP 800-171A sub-objectives:
        #   [a] privileged accounts are identified
        #   [b] MFA for local access to privileged accounts
        #   [c] MFA for network access to privileged accounts
        #   [d] MFA for network access to non-privileged accounts
        # Partial = [a]+[b]+[c] satisfied but [d] is Other Than Satisfied.
        by_id = {o.objective_id: o for o in objectives}
        cid = control.control_id
        a = by_id.get(f"{cid}[a]")
        b = by_id.get(f"{cid}[b]")
        c = by_id.get(f"{cid}[c]")
        d = by_id.get(f"{cid}[d]")

        def is_sat(o):
            return o is not None and o.result == ObjectiveResult.Result.SATISFIED

        if is_sat(a) and is_sat(b) and is_sat(c):
            if d is not None and d.result == ObjectiveResult.Result.OTHER_THAN_SATISFIED:
                return ControlResult.Status.PARTIAL
        return ControlResult.Status.NOT_MET

    if control.partial_rule == "fips":
        # Partial = any objective flagged is_partial.
        if any(o.is_partial for o in objectives):
            return ControlResult.Status.PARTIAL
        return ControlResult.Status.NOT_MET

    return ControlResult.Status.NOT_MET


def apply_derived_status(control_result, save=True):
    """Recompute and persist the derived status. Returns the new status.

    If the control has no objectives, returns the current status unchanged.
    """
    new_status = derive_control_status(control_result)
    if new_status is None:
        return control_result.status
    if control_result.status != new_status:
        control_result.status = new_status
        if save:
            control_result.save(update_fields=["status"])
    return new_status
