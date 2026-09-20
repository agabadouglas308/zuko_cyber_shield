"""Send notifications for unnotified critical alerts and new drift.

Called automatically by sync_all after every sync. Can also be run
manually:

    python manage.py notify
    python manage.py notify --organization demo
"""

from django.core.management.base import BaseCommand

from apps.orgs.models import Organization
from apps.soc.services.notifications import notify_organization


class Command(BaseCommand):
    help = "Send email notifications for new critical alerts and drift"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization",
            help="Run only for this organization slug.",
            default=None,
        )

    def handle(self, *args, **opts):
        if opts["organization"]:
            orgs = Organization.objects.filter(slug=opts["organization"])
            if not orgs.exists():
                self.stderr.write(self.style.ERROR(
                    f"Organization {opts['organization']!r} not found."
                ))
                return
        else:
            orgs = Organization.objects.all()

        total_alerts = total_drifts = total_emails = 0
        for org in orgs:
            result = notify_organization(org)
            total_alerts += result["alerts"]
            total_drifts += result["drifts"]
            total_emails += result["emails_sent"]

        self.stdout.write(self.style.SUCCESS(
            f"Notifications: alerts={total_alerts} drifts={total_drifts} "
            f"emails_sent={total_emails}"
        ))
