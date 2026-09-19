"""Shared sync logic.

Used by both the `sync_agents` management command and the
`sync_now` view triggered from the SOC dashboard.
"""

import ipaddress
import logging

from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.soc.models import SocAgent, SyncRun
from apps.soc.services import WazuhClient, WazuhError

logger = logging.getLogger(__name__)


def sync_agents(organization=None, triggered_by=None):
    """Pull agents from Wazuh and mirror them into SocAgent.

    Returns the SyncRun instance. On failure, the SyncRun has status=FAILED
    and error_message set. Never raises — the caller gets a SyncRun either way.
    """
    run = SyncRun.objects.create(
        status=SyncRun.Status.RUNNING,
        triggered_by=triggered_by,
    )

    try:
        client = WazuhClient()
        agents = client.agents(limit=1000)
    except WazuhError as exc:
        run.status = SyncRun.Status.FAILED
        run.error_message = str(exc)
        run.finished_at = timezone.now()
        run.save()
        logger.warning("sync_agents failed: %s", exc)
        return run

    seen = added = updated = 0

    for raw in agents:
        seen += 1
        agent_id = str(raw["id"])

        defaults = {
            "name": raw.get("name") or f"agent-{agent_id}",
            "ip": raw.get("ip") if _is_ip(raw.get("ip")) else None,
            "status": _normalize_status(raw.get("status")),
            "version": raw.get("version") or "",
            "os_name": _os_field(raw, "name"),
            "os_version": _os_field(raw, "version"),
            "last_keepalive": parse_datetime(raw.get("lastKeepAlive") or "")
                if raw.get("lastKeepAlive") else None,
            "wazuh_group": _first_group(raw),
        }

        obj, created = SocAgent.objects.update_or_create(
            agent_id=agent_id, defaults=defaults,
        )
        if created:
            added += 1
            if organization and not obj.organization:
                obj.organization = organization
                obj.save(update_fields=["organization"])
        else:
            updated += 1

    run.status = SyncRun.Status.SUCCESS
    run.finished_at = timezone.now()
    run.agents_seen = seen
    run.agents_added = added
    run.agents_updated = updated
    run.save()
    return run


def _is_ip(value):
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _normalize_status(raw):
    mapping = {
        "active": SocAgent.Status.ACTIVE,
        "disconnected": SocAgent.Status.DISCONNECTED,
        "never_connected": SocAgent.Status.NEVER_CONNECTED,
        "pending": SocAgent.Status.PENDING,
    }
    return mapping.get((raw or "").lower(), SocAgent.Status.PENDING)


def _first_group(raw):
    groups = raw.get("group") or []
    if isinstance(groups, list) and groups:
        return groups[0]
    if isinstance(groups, str):
        return groups
    return ""


def _os_field(raw, field):
    os_info = raw.get("os") or {}
    if isinstance(os_info, dict):
        return os_info.get(field, "") or ""
    return ""
