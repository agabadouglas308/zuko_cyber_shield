import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.catalog.models import Control, Family

EXPECTED_CONTROLS = 110
EXPECTED_TOTAL_WEIGHT = 313


class Command(BaseCommand):
    help = "Load the NIST SP 800-171 Rev 2 catalog from data/controls.json"

    def add_arguments(self, parser):
        parser.add_argument("--path", default="data/controls.json")
        parser.add_argument(
            "--strict", action="store_true",
            help="Fail if catalog isn't exactly 110 controls / 313 points",
        )

    @transaction.atomic
    def handle(self, *args, **options):
        path = Path(options["path"])
        if not path.exists():
            raise CommandError(f"Catalog file not found: {path}")

        payload = json.loads(path.read_text())
        families = payload["families"]

        family_count = control_count = 0
        for fam in families:
            family, _ = Family.objects.update_or_create(
                code=fam["code"],
                defaults={
                    "number": fam["number"],
                    "name": fam["name"],
                    "order": fam["order"],
                },
            )
            family_count += 1

            for idx, ctrl in enumerate(fam["controls"], start=1):
                Control.objects.update_or_create(
                    control_id=ctrl["control_id"],
                    defaults={
                        "family": family,
                        "title": ctrl["title"],
                        "requirement": ctrl["requirement"],
                        "discussion": ctrl.get("discussion", ""),
                        "sprs_weight": ctrl["sprs_weight"],
                        "partial_rule": ctrl.get("partial_rule") or "",
                        "partial_deduction": ctrl.get("partial_deduction"),
                        "cmmc_level_1": ctrl.get("cmmc_level_1", False),
                        "objectives": ctrl.get("objectives", []),
                        "order": idx,
                    },
                )
                control_count += 1

        total_weight = sum(Control.objects.values_list("sprs_weight", flat=True))
        self.stdout.write(
            f"Families: {family_count}  Controls: {control_count}  "
            f"Total weight: {total_weight}"
        )

        if options["strict"]:
            if control_count != EXPECTED_CONTROLS:
                raise CommandError(
                    f"Expected {EXPECTED_CONTROLS} controls, got {control_count}."
                )
            if total_weight != EXPECTED_TOTAL_WEIGHT:
                raise CommandError(
                    f"Total weight is {total_weight}, expected {EXPECTED_TOTAL_WEIGHT}. "
                    f"The -203 floor is not reachable with this catalog."
                )

        self.stdout.write(self.style.SUCCESS("Catalog seeded."))