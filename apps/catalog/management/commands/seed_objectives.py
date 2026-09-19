import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.catalog.models import Control


class Command(BaseCommand):
    help = "Load NIST SP 800-171A assessment objectives into Control.objectives"

    def add_arguments(self, parser):
        parser.add_argument("--path", default="data/objectives.json")

    @transaction.atomic
    def handle(self, *args, **options):
        path = Path(options["path"])
        if not path.exists():
            raise CommandError(f"Objectives file not found: {path}")

        payload = json.loads(path.read_text())
        objectives = payload["controls"]

        updated = 0
        missing = []
        for control_id, objs in objectives.items():
            try:
                control = Control.objects.get(control_id=control_id)
            except Control.DoesNotExist:
                missing.append(control_id)
                continue
            control.objectives = objs
            control.save(update_fields=["objectives"])
            updated += 1

        self.stdout.write(f"Updated {updated} controls with objectives.")
        if missing:
            self.stdout.write(self.style.WARNING(
                f"Controls not found in DB: {', '.join(missing)}"
            ))

        total_objectives = sum(len(c.objectives) for c in Control.objects.all())
        self.stdout.write(f"Total objectives in DB: {total_objectives}")
