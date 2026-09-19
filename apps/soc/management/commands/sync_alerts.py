from django.core.management.base import BaseCommand

from apps.orgs.models import Organization
from apps.soc.services.alerts import sync_alerts


class Command(BaseCommand):
    help = "Read new alerts from the Wazuh alerts file into the local DB"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization",
            help="Slug of the Organization to assign new alerts to.",
            default=None,
        )

    def handle(self, *args, **opts):
        org = None
        if opts["organization"]:
            org = Organization.objects.filter(slug=opts["organization"]).first()
            if not org:
                self.stderr.write(self.style.ERROR(
                    f"Organization {opts['organization']!r} not found."
                ))
                return

        run = sync_alerts(organization=org)

        if run.status == run.Status.FAILED:
            self.stderr.write(self.style.ERROR(f"Sync failed: {run.error_message}"))
            return

        self.stdout.write(self.style.SUCCESS(
            f"Alerts synced. seen={run.agents_seen} "
            f"new={run.agents_added} existing={run.agents_updated}"
        ))
