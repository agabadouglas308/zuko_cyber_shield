from django.core.management.base import BaseCommand

from apps.orgs.models import Organization
from apps.soc.services.sync import sync_agents


class Command(BaseCommand):
    help = "Sync agents from Wazuh into the local database"

    def add_arguments(self, parser):
        parser.add_argument(
            "--organization",
            help="Slug of the Organization to assign new agents to.",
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

        run = sync_agents(organization=org)

        if run.status == run.Status.FAILED:
            self.stderr.write(self.style.ERROR(f"Sync failed: {run.error_message}"))
            return

        self.stdout.write(self.style.SUCCESS(
            f"Synced. seen={run.agents_seen} added={run.agents_added} "
            f"updated={run.agents_updated}"
        ))
