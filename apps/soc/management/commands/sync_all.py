"""Run every sync operation for every organization.

Intended to be called periodically by a scheduler (systemd timer or cron).
Each underlying sync is idempotent, so overlapping runs are safe — the
worst case is redundant work, not duplicated data.

Usage:
    python manage.py sync_all
    python manage.py sync_all --organization demo
"""

import logging

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.orgs.models import Organization
from apps.soc.services.alerts import sync_alerts
from apps.soc.services.drift import sync_drift
from apps.soc.services.notifications import notify_organization
from apps.soc.services.sync import sync_agents

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run agents, alerts, and drift sync for every organization"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization",
            help="Run only for this organization slug.",
            default=None,
        )

    def handle(self, *args, **opts):
        started = timezone.now()

        if opts["organization"]:
            orgs = Organization.objects.filter(slug=opts["organization"])
            if not orgs.exists():
                self.stderr.write(self.style.ERROR(
                    f"Organization {opts['organization']!r} not found."
                ))
                return
        else:
            orgs = Organization.objects.all()

        total_agents = total_alerts = total_drifts = 0
        total_notified_alerts = total_notified_drifts = 0
        failed_orgs = []

        for org in orgs:
            try:
                agents_run = sync_agents(organization=org)
                if agents_run.status == agents_run.Status.SUCCESS:
                    total_agents += agents_run.agents_added + agents_run.agents_updated
                else:
                    failed_orgs.append((org.slug, "agents", agents_run.error_message))

                alerts_run = sync_alerts(organization=org)
                if alerts_run.status == alerts_run.Status.SUCCESS:
                    total_alerts += alerts_run.agents_added + alerts_run.agents_updated
                else:
                    failed_orgs.append((org.slug, "alerts", alerts_run.error_message))

                drift_run = sync_drift(organization=org)
                if drift_run.status == drift_run.Status.SUCCESS:
                    total_drifts += drift_run.agents_added + drift_run.agents_updated
                else:
                    failed_orgs.append((org.slug, "drift", drift_run.error_message))

                # After syncing, send notifications for anything new
                notify_result = notify_organization(org)
                total_notified_alerts += notify_result["alerts"]
                total_notified_drifts += notify_result["drifts"]

            except Exception as exc:  # noqa: BLE001
                # A single org's failure must not stop the loop
                logger.exception("sync_all: %s failed", org.slug)
                failed_orgs.append((org.slug, "unexpected", str(exc)))

        elapsed = (timezone.now() - started).total_seconds()

        if failed_orgs:
            self.stderr.write(self.style.WARNING(
                f"Completed with {len(failed_orgs)} failures:"
            ))
            for slug, stage, msg in failed_orgs:
                self.stderr.write(f"  {slug}/{stage}: {msg[:120]}")

        self.stdout.write(self.style.SUCCESS(
            f"sync_all done in {elapsed:.1f}s — "
            f"orgs={orgs.count()} agents={total_agents} "
            f"alerts={total_alerts} drifts={total_drifts} "
            f"notified_alerts={total_notified_alerts} notified_drifts={total_notified_drifts}"
        ))
