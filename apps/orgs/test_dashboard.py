from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.assessments.models import Assessment, ControlResult, ScoreSnapshot
from apps.catalog.models import Control
from apps.orgs.models import Membership, Organization

User = get_user_model()


class DashboardTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        cls.viewer = User.objects.create_user("v@example.com", password="pw")
        cls.outsider = User.objects.create_user("o@example.com", password="pw")
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )

    def setUp(self):
        self.client.force_login(self.viewer)

    def test_requires_login(self):
        self.client.logout()
        resp = self.client.get(reverse("orgs:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 302)

    def test_outsider_forbidden(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("orgs:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 403)

    def test_member_can_view_empty_dashboard(self):
        resp = self.client.get(reverse("orgs:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["stats"]["snapshot_count"], 0)

    def test_snapshots_appear_in_series(self):
        # Create two finalized assessments with different scores
        a1 = Assessment.objects.create(organization=self.org, label="Q1", created_by=self.viewer)
        ControlResult.objects.bulk_create([
            ControlResult(assessment=a1, control=c, status="met")
            for c in Control.objects.all()
        ])
        ScoreSnapshot.objects.create(assessment=a1, score=110, reason="finalized", recorded_by=self.viewer)

        a2 = Assessment.objects.create(organization=self.org, label="Q2", created_by=self.viewer)
        ControlResult.objects.bulk_create([
            ControlResult(assessment=a2, control=c, status="met")
            for c in Control.objects.all()
        ])
        # Mark one control as not_met to bring score below 110
        a2.results.filter(control__control_id="3.1.1").update(status="not_met")
        ScoreSnapshot.objects.create(assessment=a2, score=105, reason="finalized", recorded_by=self.viewer)

        resp = self.client.get(reverse("orgs:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.context["stats"]["snapshot_count"], 2)
        self.assertEqual(resp.context["stats"]["latest_score"], 105)
        self.assertEqual(resp.context["stats"]["first_score"], 110)
        self.assertEqual(resp.context["stats"]["delta"], -5)

    def test_live_assessments_listed(self):
        a = Assessment.objects.create(organization=self.org, label="Live", created_by=self.viewer)
        ControlResult.objects.bulk_create([
            ControlResult(assessment=a, control=c)
            for c in Control.objects.all()
        ])
        resp = self.client.get(reverse("orgs:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(len(resp.context["live"]), 1)
        self.assertEqual(resp.context["live"][0]["score"], 110)
