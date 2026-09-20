"""Compare Wazuh SCA findings to Zuko control results.

Reads SCA checks from the Wazuh API for every agent in an organization,
maps the NIST 800-171 tags on each failing check to the Zuko control
catalog, and creates/updates/resolves ControlDrift rows accordingly.

A drift is only created when the control is currently marked 'Met'.
Controls that are already known to be failing (not_met, partial, na) are
not flagged — the assessment already reflects the gap.
"""

import logging

from django.utils import timezone

from apps.assessments.models import Assessment, ControlResult
from apps.catalog.models import Control
from apps.soc.data.nist_mapping import map_800_53_to_800_171
from apps.soc.models import ControlDrift, SocAgent, SyncRun
from apps.soc.services import WazuhClient, WazuhError

logger = logging.getLogger(__name__)


def get_active_assessment(organization):
    """The most recent assessment for an org. Used to compare against."""
    return Assessment.objects.filter(
        organization=organization,
    ).order_by("-created_at").first()


def sync_drift(organization, triggered_by=None):
    """Detect and resolve drift for one organization.

    Returns a SyncRun. Never raises.
    """
    run = SyncRun.objects.create(
        status=SyncRun.Status.RUNNING,
        triggered_by=triggered_by,
    )

    assessment = get_active_assessment(organization)
    if assessment is None:
        run.status = SyncRun.Status.SUCCESS
        run.finished_at = timezone.now()
        run.save()
        logger.info("sync_drift: no assessment for %s, nothing to do", organization.slug)
        return run

    agents = list(SocAgent.objects.filter(
        organization=organization,
    ).exclude(status=SocAgent.Status.NEVER_CONNECTED))

    client = WazuhClient()

    # Keys of every currently-failing check we saw in this pass, per agent.
    # Used at the end to resolve drifts that no longer apply.
    failing_keys = set()
    created = updated = resolved = 0
    errors = 0

    for agent in agents:
        try:
            policies = client.sca_policies(agent.agent_id)
        except WazuhError as exc:
            logger.warning("SCA policies failed for agent %s: %s", agent.agent_id, exc)
            errors += 1
            continue

        for policy in policies:
            policy_id = str(policy.get("policy_id") or policy.get("id") or "")
            if not policy_id:
                continue

            try:
                checks = client.sca_checks(agent.agent_id, policy_id)
            except WazuhError as exc:
                logger.warning("SCA checks failed for %s/%s: %s", agent.agent_id, policy_id, exc)
                errors += 1
                continue

            for check in checks:
                if check.get("result") != "failed":
                    continue

                check_id = str(check.get("id") or "")
                if not check_id:
                    continue

                nist_ids = _nist_control_ids(check)
                if not nist_ids:
                    continue

                for control_id in nist_ids:
                    result = _upsert_drift(
                        organization=organization,
                        assessment=assessment,
                        agent=agent,
                        policy_id=policy_id,
                        check_id=check_id,
                        check=check,
                        control_id=control_id,
                    )
                    if result == "created":
                        created += 1
                    elif result == "updated":
                        updated += 1
                    elif result == "skipped":
                        pass

                    failing_keys.add((agent.agent_id, policy_id, check_id))

    # Resolve any active drift whose failing key is no longer present.
    active = ControlDrift.objects.filter(
        organization=organization, state=ControlDrift.State.ACTIVE,
    )
    now = timezone.now()
    for drift in active:
        key = (drift.wazuh_agent_id, drift.sca_policy_id, drift.sca_check_id)
        if key not in failing_keys:
            drift.state = ControlDrift.State.RESOLVED
            drift.resolved_at = now
            drift.save(update_fields=["state", "resolved_at"])
            resolved += 1

    run.status = SyncRun.Status.SUCCESS
    run.finished_at = now
    run.agents_seen = len(agents)
    run.agents_added = created
    run.agents_updated = updated
    run.error_message = "" if errors == 0 else f"{errors} errors during sync"
    run.save()
    return run


def _nist_control_ids(check):
    """Extract NIST 800-171 control IDs from a Wazuh SCA check.

    Strategy:
    1. If the check carries a direct nist_800_171 tag, use it.
    2. Otherwise, fall back to the nist_sp_800-53 tag and map through the
       static correspondence table from NIST SP 800-171 Appendix D.

    Wazuh 4.x stores compliance as a list of {"key": ..., "value": ...}
    pairs. Older versions used a flat dict. Both are handled here.
    """
    compliance = check.get("compliance")

    def _split(value):
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        if isinstance(value, list):
            return [str(v).strip() for v in value if v]
        return []

    def _read_key(keys):
        if isinstance(compliance, list):
            for item in compliance:
                if isinstance(item, dict) and item.get("key") in keys:
                    return _split(item.get("value"))
        if isinstance(compliance, dict):
            for k in keys:
                if k in compliance:
                    return _split(compliance[k])
        return []

    # Direct 800-171 tag
    direct = _read_key(("nist_800_171", "nist_800-171", "nist_800_171r2"))
    if direct:
        return direct

    # Fall back to 800-53 and map
    controls_800_53 = _read_key(("nist_sp_800-53", "nist_sp_800_53", "nist_800-53"))
    if controls_800_53:
        return map_800_53_to_800_171(controls_800_53)

    return []


def _upsert_drift(*, organization, assessment, agent, policy_id, check_id,
                  check, control_id):
    """Create, update, or skip a drift row. Returns 'created', 'updated',
    or 'skipped'."""
    control = Control.objects.filter(control_id=control_id).first()
    if control is None:
        return "skipped"

    control_result = ControlResult.objects.filter(
        assessment=assessment, control=control,
    ).first()

    # No control result in the active assessment — nothing to compare against
    if control_result is None:
        return "skipped"

    # Only flag drift when the assessor said Met. Other statuses already
    # reflect the gap and don't need a drift signal.
    if control_result.status != ControlResult.Status.MET:
        return "skipped"

    defaults = {
        "organization": organization,
        "control_result": control_result,
        "agent": agent,
        "recorded_status": control_result.status,
        "sca_policy_id": policy_id,
        "sca_check_title": (check.get("title") or "")[:512],
        "sca_check_rationale": check.get("rationale") or "",
        "sca_check_remediation": check.get("remediation") or "",
        "state": ControlDrift.State.ACTIVE,
        "resolved_at": None,
    }

    obj, created = ControlDrift.objects.update_or_create(
        control=control,
        wazuh_agent_id=agent.agent_id,
        sca_check_id=check_id,
        defaults=defaults,
    )
    return "created" if created else "updated"
