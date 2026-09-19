"""Ingest Wazuh alerts from the manager's local alerts.json file."""

import hashlib
import json
import logging
from datetime import datetime
from pathlib import Path

from django.conf import settings
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.soc.models import SocAgent, SocAlert, SyncRun

logger = logging.getLogger(__name__)

CURSOR_FILE = Path(settings.BASE_DIR) / ".alerts_cursor"


def sync_alerts(organization=None, triggered_by=None):
    run = SyncRun.objects.create(
        status=SyncRun.Status.RUNNING,
        triggered_by=triggered_by,
    )

    alerts_path = Path(settings.WAZUH_ALERTS_PATH)
    if not alerts_path.exists():
        run.status = SyncRun.Status.FAILED
        run.error_message = f"Alerts file not found: {alerts_path}"
        run.finished_at = timezone.now()
        run.save()
        logger.warning("sync_alerts: %s", run.error_message)
        return run

    try:
        start_offset = _read_cursor()
        file_size = alerts_path.stat().st_size
        if start_offset > file_size:
            start_offset = 0

        added = updated = seen = 0

        with alerts_path.open("r", encoding="utf-8", errors="replace") as f:
            f.seek(start_offset)
            for line in f:
                line = line.strip()
                if not line:
                    continue
                seen += 1
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue
                created = _ingest_alert(raw, organization)
                if created:
                    added += 1
                else:
                    updated += 1
            _write_cursor(f.tell())

    except PermissionError:
        run.status = SyncRun.Status.FAILED
        run.error_message = (
            f"Permission denied reading {alerts_path}. "
            f"Add your user to the 'wazuh' group and re-login."
        )
        run.finished_at = timezone.now()
        run.save()
        logger.warning("sync_alerts: %s", run.error_message)
        return run

    run.status = SyncRun.Status.SUCCESS
    run.finished_at = timezone.now()
    run.agents_seen = seen
    run.agents_added = added
    run.agents_updated = updated
    run.save()
    return run


def _ingest_alert(raw, organization):
    rule = raw.get("rule") or {}
    agent = raw.get("agent") or {}
    mitre = rule.get("mitre") or {}

    timestamp_str = raw.get("timestamp") or ""
    timestamp = parse_datetime(timestamp_str)
    if timestamp is None:
        try:
            timestamp = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            timestamp = timezone.now()
    if timezone.is_naive(timestamp):
        timestamp = timezone.make_aware(timestamp, timezone.utc)

    wazuh_agent_id = str(agent.get("id") or "")
    rule_id = str(rule.get("id") or "")
    full_log = raw.get("full_log") or ""

    fingerprint = _fingerprint(wazuh_agent_id, timestamp_str, rule_id, full_log)

    soc_agent = SocAgent.objects.filter(agent_id=wazuh_agent_id).first() if wazuh_agent_id else None

    defaults = {
        "timestamp": timestamp,
        "rule_id": rule_id,
        "rule_description": (rule.get("description") or "")[:512],
        "rule_level": int(rule.get("level") or 0),
        "rule_groups": rule.get("groups") or [],
        "mitre_ids": mitre.get("id") or [],
        "mitre_tactics": mitre.get("tactic") or [],
        "mitre_techniques": mitre.get("technique") or [],
        "wazuh_agent_id": wazuh_agent_id,
        "agent_name": (agent.get("name") or "")[:255],
        "agent": soc_agent,
        "full_log": full_log,
        "organization": organization or (soc_agent.organization if soc_agent else None),
    }

    _, created = SocAlert.objects.update_or_create(
        fingerprint=fingerprint,
        defaults=defaults,
    )
    return created


def _fingerprint(agent_id, timestamp, rule_id, full_log):
    raw = f"{agent_id}|{timestamp}|{rule_id}|{full_log}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _read_cursor():
    if CURSOR_FILE.exists():
        try:
            return int(CURSOR_FILE.read_text().strip())
        except (ValueError, OSError):
            return 0
    return 0


def _write_cursor(offset):
    try:
        CURSOR_FILE.write_text(str(offset))
    except OSError as exc:
        logger.warning("Could not write alerts cursor: %s", exc)
