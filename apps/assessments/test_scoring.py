from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db.models import Sum
from django.test import TestCase

from apps.assessments.models import Assessment, ControlResult
from apps.catalog.models import Control
from apps.orgs.models import Organization

User = get_user_model()


class SeededTestCase(TestCase):
    """Base class: loads the real catalog into the test database once per class."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        super().setUpTestData()


class CatalogIntegrityTests(SeededTestCase):
    def test_control_count(self):
        self.assertEqual(Control.objects.count(), 110)

    def test_total_weight_supports_the_documented_floor(self):
        total = Control.objects.aggregate(w=Sum("sprs_weight"))["w"]
        self.assertEqual(total, 313, f"Weights sum to {total}, expected 313")

    def test_only_mfa_and_fips_have_partial_rules(self):
        rules = set(
            Control.objects.exclude(partial_rule="")
            .values_list("control_id", flat=True)
        )
        self.assertEqual(rules, {"3.5.3", "3.13.11"})

    def test_partial_deductions_are_set(self):
        for cid in ("3.5.3", "3.13.11"):
            c = Control.objects.get(control_id=cid)
            self.assertEqual(c.partial_deduction, 3, f"{cid} partial_deduction wrong")


class ScoringTests(SeededTestCase):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        cls.org = Organization.objects.create(name="Test Co", slug="test-co")
        cls.user = User.objects.create_user("a@example.com", password="x")

    def _make_assessment(self):
        a = Assessment.objects.create(
            organization=self.org, label="Baseline", created_by=self.user
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=a, control=c)
            for c in Control.objects.all()
        ])
        return a

    def test_all_met_scores_110(self):
        a = self._make_assessment()
        a.results.update(status=ControlResult.Status.MET)
        self.assertEqual(a.score(), 110)

    def test_all_not_met_hits_the_floor(self):
        a = self._make_assessment()
        a.results.update(status=ControlResult.Status.NOT_MET)
        self.assertEqual(a.score(), -203)

    def test_na_does_not_deduct(self):
        a = self._make_assessment()
        a.results.update(status=ControlResult.Status.MET)
        first = a.results.first()
        first.status = ControlResult.Status.NA
        first.save()
        self.assertEqual(a.score(), 110)

    def test_partial_mfa_deducts_three(self):
        a = self._make_assessment()
        a.results.update(status=ControlResult.Status.MET)
        a.results.filter(control__control_id="3.5.3").update(
            status=ControlResult.Status.PARTIAL
        )
        self.assertEqual(a.score(), 107)

    def test_partial_without_deduction_raises(self):
        """A PARTIAL control with no partial_deduction must refuse to score."""
        a = self._make_assessment()
        a.results.update(status=ControlResult.Status.MET)
        Control.objects.filter(control_id="3.5.3").update(partial_deduction=None)
        a.results.filter(control__control_id="3.5.3").update(
            status=ControlResult.Status.PARTIAL
        )
        with self.assertRaises(ValueError):
            a.score()
