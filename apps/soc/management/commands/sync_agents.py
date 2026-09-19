"""Pull the agent list from Wazuh and mirror it into SocAgent.

Idempotent — running it twice in a row produces the same result.
Records one SyncRun per invocation, success or failure.
"""

import ipaddress

from django.core.management.base import BaseCommand
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.soc.models import SocAgent, SyncRun
from apps.soc.services import WazuhClient, WazuhError


class Command(BaseCommand):
    help = "Sync agents from Wazuh into the local database"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization",
            help="Slug of the Organization to assign new agents to.",
            default=None,
        )
        parser.add_argument(
            "--dry-run", action="store_true",
            help="Report what would change without writing to the DB.",
        )

    def handle(self, *args, **opts):
        from apps.orgs.models import Organization

        org = None
        if opts["organization"]:
            org = Organization.objects.filter(slug=opts["organization"]).first()
            if not org:
                self.stderr.write(self.style.ERROR(
                    f"Organization {opts['organization']!r} not found."
                ))
                return

        dry_run = opts["dry_run"]

        run = None
        if not dry_run:
            run = SyncRun.objects.create(status=SyncRun.Status.RUNNING)

        try:
            client = WazuhClient()
            agents = client.agents(limit=1000)
        except WazuhError as exc:
            if run:
                run.status = SyncRun.Status.FAILED
                run.error_message = str(exc)
                run.finished_at = timezone.now()
                run.save()
            self.stderr.write(self.style.ERROR(str(exc)))
            return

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

            if dry_run:
                if SocAgent.objects.filter(agent_id=agent_id).exists():
                    updated += 1
                else:
                    added += 1
                continue

            obj, created = SocAgent.objects.update_or_create(
                agent_id=agent_id,
                defaults=defaults,
            )
            if created:
                added += 1
                if org and not obj.organization:
                    obj.organization = org
                    obj.save(update_fields=["organization"])
            else:
                updated += 1

        if run:
            run.status = SyncRun.Status.SUCCESS
            run.finished_at = timezone.now()
            run.agents_seen = seen
            run.agents_added = added
            run.agents_updated = updated
            run.save()

        prefix = "[DRY RUN] " if dry_run else ""
        self.stdout.write(self.style.SUCCESS(
            f"{prefix}Synced. seen={seen} added={added} updated={updated}"
        ))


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
