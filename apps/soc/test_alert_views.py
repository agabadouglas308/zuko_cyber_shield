from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.orgs.models import Membership, Organization
from apps.soc.models import SocAlert

User = get_user_model()


def make_alert(org, level=10, desc="Test alert", status="new", **kwargs):
    return SocAlert.objects.create(
        fingerprint=f"fp-{timezone.now().timestamp()}-{desc[:5]}-{level}",
        timestamp=timezone.now(),
        rule_id="9999",
        rule_description=desc,
        rule_level=level,
        wazuh_agent_id="000",
        agent_name="fedora",
        organization=org,
        triage_status=status,
        **kwargs,
    )


class AlertListTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.viewer = User.objects.create_user("v@example.com", password="pw")
        cls.outsider = User.objects.create_user("o@example.com", password="pw")
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )

    def test_requires_login(self):
        self.client.logout()
        resp = self.client.get(reverse("soc:alerts", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 302)

    def test_outsider_404(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("soc:alerts", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_empty_list(self):
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:alerts", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["counts"]["total"], 0)

    def test_alerts_shown(self):
        make_alert(self.org, level=15, desc="critical one")
        make_alert(self.org, level=5, desc="medium one")
        make_alert(self.org, level=2, desc="low one")

        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:alerts", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.context["counts"]["total"], 3)
        self.assertEqual(resp.context["counts"]["critical"], 1)
        self.assertEqual(resp.context["counts"]["medium"], 1)
        self.assertEqual(resp.context["counts"]["low"], 1)
        self.assertContains(resp, "critical one")

    def test_severity_filter(self):
        make_alert(self.org, level=15, desc="critical one")
        make_alert(self.org, level=5, desc="medium one")

        self.client.force_login(self.viewer)
        resp = self.client.get(
            reverse("soc:alerts", kwargs={"slug": self.org.slug}),
            {"severity": "critical"},
        )
        self.assertEqual(len(resp.context["alerts"]), 1)
        self.assertContains(resp, "critical one")
        self.assertNotContains(resp, "medium one")

    def test_status_filter(self):
        make_alert(self.org, level=5, status="new", desc="new one")
        make_alert(self.org, level=5, status="resolved", desc="resolved one")

        self.client.force_login(self.viewer)
        resp = self.client.get(
            reverse("soc:alerts", kwargs={"slug": self.org.slug}),
            {"status": "resolved"},
        )
        self.assertEqual(len(resp.context["alerts"]), 1)
        self.assertContains(resp, "resolved one")
        self.assertNotContains(resp, "new one")

    def test_other_org_alerts_not_shown(self):
        other = Organization.objects.create(name="Other", slug="other")
        make_alert(self.org, desc="ours")
        make_alert(other, desc="theirs")

        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:alerts", kwargs={"slug": self.org.slug}))
        self.assertContains(resp, "ours")
        self.assertNotContains(resp, "theirs")


class AlertDetailTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.assessor = User.objects.create_user("a@example.com", password="pw")
        cls.viewer = User.objects.create_user("v@example.com", password="pw")
        Membership.objects.create(
            user=cls.assessor, organization=cls.org, role=Membership.Role.ASSESSOR,
        )
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )
        cls.alert = make_alert(cls.org, level=12, desc="Investigate me")

    def test_detail_view(self):
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:alert_detail", kwargs={"pk": self.alert.pk}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Investigate me")

    def test_viewer_cannot_triage(self):
        self.client.force_login(self.viewer)
        resp = self.client.post(
            reverse("soc:alert_triage", kwargs={"pk": self.alert.pk}),
            {"status": "resolved", "notes": "done"},
        )
        self.assertEqual(resp.status_code, 404)
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.triage_status, "new")

    def test_assessor_can_triage(self):
        self.client.force_login(self.assessor)
        resp = self.client.post(
            reverse("soc:alert_triage", kwargs={"pk": self.alert.pk}),
            {"status": "resolved", "notes": "handled"},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.triage_status, "resolved")
        self.assertEqual(self.alert.triage_notes, "handled")
        self.assertEqual(self.alert.triaged_by, self.assessor)
        self.assertIsNotNone(self.alert.triaged_at)
        self.assertContains(resp, "marked as Resolved")

    def test_invalid_status_rejected(self):
        self.client.force_login(self.assessor)
        self.client.post(
            reverse("soc:alert_triage", kwargs={"pk": self.alert.pk}),
            {"status": "nonsense"},
        )
        self.alert.refresh_from_db()
        self.assertEqual(self.alert.triage_status, "new")

    def test_get_method_not_allowed_for_triage(self):
        self.client.force_login(self.assessor)
        resp = self.client.get(
            reverse("soc:alert_triage", kwargs={"pk": self.alert.pk})
        )
        self.assertEqual(resp.status_code, 405)
