from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.orgs.models import Membership, Organization
from apps.soc.models import SocAgent, SyncRun

User = get_user_model()


class SocDashboardTests(TestCase):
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
        resp = self.client.get(reverse("soc:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)

    def test_outsider_gets_404(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("soc:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_member_can_view_empty_dashboard(self):
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["counts"]["total"], 0)
        self.assertContains(resp, "No agents have been synced")

    def test_agents_shown_for_org(self):
        SocAgent.objects.create(
            agent_id="001", name="web-01", status=SocAgent.Status.ACTIVE,
            ip="10.0.0.1", organization=self.org,
        )
        SocAgent.objects.create(
            agent_id="002", name="db-01", status=SocAgent.Status.DISCONNECTED,
            organization=self.org,
        )
        # Agent in a different org — must not appear
        other = Organization.objects.create(name="Other", slug="other")
        SocAgent.objects.create(
            agent_id="003", name="intruder", status=SocAgent.Status.ACTIVE,
            organization=other,
        )

        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.context["counts"]["total"], 2)
        self.assertEqual(resp.context["counts"]["active"], 1)
        self.assertEqual(resp.context["counts"]["disconnected"], 1)
        self.assertContains(resp, "web-01")
        self.assertContains(resp, "db-01")
        self.assertNotContains(resp, "intruder")

    def test_sync_history_shown(self):
        SyncRun.objects.create(status=SyncRun.Status.SUCCESS, agents_seen=5, agents_added=3)
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:dashboard", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Success")
