from django.core.management.base import BaseCommand

from apps.orgs.models import Organization
from apps.soc.services.drift import sync_drift


class Command(BaseCommand):
    help = "Detect and resolve control drift for an organization"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization", required=True,
            help="Slug of the Organization to sync drift for.",
        )

    def handle(self, *args, **opts):
        org = Organization.objects.filter(slug=opts["organization"]).first()
        if not org:
            self.stderr.write(self.style.ERROR(
                f"Organization {opts['organization']!r} not found."
            ))
            return

        run = sync_drift(organization=org)

        if run.status == run.Status.FAILED:
            self.stderr.write(self.style.ERROR(f"Sync failed: {run.error_message}"))
            return

        self.stdout.write(self.style.SUCCESS(
            f"Drift synced. agents={run.agents_seen} "
            f"created={run.agents_added} updated={run.agents_updated}"
        ))
