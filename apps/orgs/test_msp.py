from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.orgs.models import Membership, Organization
from apps.orgs.permissions import can_admin, can_edit, can_view, get_role, visible_organizations
from apps.soc.models import SocAgent, SocAlert

User = get_user_model()


class MspPermissionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.msp = Organization.objects.create(name="Acme MSP", slug="acme-msp", is_msp=True)
        cls.acme = Organization.objects.create(name="Client Co", slug="client-co", managed_by=cls.msp)

        cls.msp_admin = User.objects.create_user("mspadmin@example.com", password="pw")
        cls.msp_assessor = User.objects.create_user("mspassessor@example.com", password="pw")
        cls.msp_viewer = User.objects.create_user("mspviewer@example.com", password="pw")
        cls.client_admin = User.objects.create_user("clientadmin@example.com", password="pw")
        cls.outsider = User.objects.create_user("outsider@example.com", password="pw")

        Membership.objects.create(user=cls.msp_admin, organization=cls.msp, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.msp_assessor, organization=cls.msp, role=Membership.Role.ASSESSOR)
        Membership.objects.create(user=cls.msp_viewer, organization=cls.msp, role=Membership.Role.VIEWER)
        Membership.objects.create(user=cls.client_admin, organization=cls.acme, role=Membership.Role.ADMIN)

    def test_msp_admin_sees_client_as_admin(self):
        self.assertEqual(get_role(self.msp_admin, self.acme), Membership.Role.ADMIN)
        self.assertTrue(can_admin(self.msp_admin, self.acme))
        self.assertTrue(can_edit(self.msp_admin, self.acme))

    def test_msp_assessor_sees_client_as_assessor(self):
        self.assertEqual(get_role(self.msp_assessor, self.acme), Membership.Role.ASSESSOR)
        self.assertFalse(can_admin(self.msp_assessor, self.acme))
        self.assertTrue(can_edit(self.msp_assessor, self.acme))

    def test_msp_viewer_sees_client_as_viewer(self):
        self.assertEqual(get_role(self.msp_viewer, self.acme), Membership.Role.VIEWER)
        self.assertFalse(can_edit(self.msp_viewer, self.acme))
        self.assertTrue(can_view(self.msp_viewer, self.acme))

    def test_higher_role_wins_with_direct_membership(self):
        Membership.objects.create(user=self.msp_admin, organization=self.acme, role=Membership.Role.VIEWER)
        self.assertEqual(get_role(self.msp_admin, self.acme), Membership.Role.ADMIN)

    def test_outsider_has_no_role(self):
        self.assertIsNone(get_role(self.outsider, self.acme))
        self.assertIsNone(get_role(self.outsider, self.msp))

    def test_client_admin_does_not_get_msp_access(self):
        self.assertIsNone(get_role(self.client_admin, self.msp))

    def test_visible_organizations_includes_clients(self):
        orgs = list(visible_organizations(self.msp_admin).values_list("slug", flat=True))
        self.assertIn("acme-msp", orgs)
        self.assertIn("client-co", orgs)

    def test_visible_organizations_excludes_unrelated(self):
        Organization.objects.create(name="Unrelated", slug="unrelated")
        orgs = list(visible_organizations(self.msp_admin).values_list("slug", flat=True))
        self.assertNotIn("unrelated", orgs)


class MspClientListTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.msp = Organization.objects.create(name="Acme MSP", slug="acme-msp", is_msp=True)
        cls.alpha = Organization.objects.create(name="Alpha", slug="alpha", managed_by=cls.msp)
        cls.beta = Organization.objects.create(name="Beta", slug="beta", managed_by=cls.msp)
        cls.gamma = Organization.objects.create(name="Gamma", slug="gamma")

        cls.msp_admin = User.objects.create_user("mspadmin@example.com", password="pw")
        cls.msp_viewer = User.objects.create_user("mspviewer@example.com", password="pw")
        cls.outsider = User.objects.create_user("outsider@example.com", password="pw")

        Membership.objects.create(user=cls.msp_admin, organization=cls.msp, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.msp_viewer, organization=cls.msp, role=Membership.Role.VIEWER)

    def test_msp_admin_can_view_list(self):
        self.client.force_login(self.msp_admin)
        resp = self.client.get(reverse("orgs:msp_clients", kwargs={"msp_slug": self.msp.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Alpha")
        self.assertContains(resp, "Beta")
        self.assertNotContains(resp, "Gamma")

    def test_viewer_cannot_view_msp_list(self):
        self.client.force_login(self.msp_viewer)
        resp = self.client.get(reverse("orgs:msp_clients", kwargs={"msp_slug": self.msp.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_outsider_404(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("orgs:msp_clients", kwargs={"msp_slug": self.msp.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_non_msp_org_returns_404(self):
        self.client.force_login(self.msp_admin)
        resp = self.client.get(reverse("orgs:msp_clients", kwargs={"msp_slug": self.alpha.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_metrics_shown(self):
        SocAgent.objects.create(
            agent_id="001", name="a1", status=SocAgent.Status.ACTIVE,
            organization=self.alpha,
        )
        SocAlert.objects.create(
            fingerprint="fp1",
            timestamp=timezone.now(),
            rule_id="9999", rule_description="test", rule_level=15,
            wazuh_agent_id="001", organization=self.alpha,
        )
        self.client.force_login(self.msp_admin)
        resp = self.client.get(reverse("orgs:msp_clients", kwargs={"msp_slug": self.msp.slug}))
        row = resp.context["rows"][0]
        self.assertEqual(row["organization"], self.alpha)
        self.assertEqual(row["agents"]["active"], 1)
        self.assertEqual(row["alerts"]["critical"], 1)


class MspClientCreateTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.msp = Organization.objects.create(name="Acme MSP", slug="acme-msp", is_msp=True)
        cls.msp_admin = User.objects.create_user("mspadmin@example.com", password="pw")
        cls.msp_viewer = User.objects.create_user("mspviewer@example.com", password="pw")
        Membership.objects.create(user=cls.msp_admin, organization=cls.msp, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.msp_viewer, organization=cls.msp, role=Membership.Role.VIEWER)

    def _url(self):
        return reverse("orgs:msp_client_create", kwargs={"msp_slug": self.msp.slug})

    def test_admin_creates_client(self):
        self.client.force_login(self.msp_admin)
        resp = self.client.post(self._url(), {
            "name": "New Client",
            "slug": "new-client",
            "wazuh_group": "newclient",
        })
        self.assertEqual(resp.status_code, 302)

        client = Organization.objects.get(slug="new-client")
        self.assertEqual(client.managed_by, self.msp)
        self.assertFalse(client.is_msp)
        self.assertEqual(client.wazuh_group, "newclient")

        self.assertTrue(
            Membership.objects.filter(
                user=self.msp_admin, organization=client, role=Membership.Role.ADMIN
            ).exists()
        )

    def test_viewer_cannot_create(self):
        self.client.force_login(self.msp_viewer)
        resp = self.client.post(self._url(), {
            "name": "X", "slug": "x", "wazuh_group": "x",
        })
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(Organization.objects.filter(slug="x").exists())

    def test_duplicate_slug_rejected(self):
        Organization.objects.create(name="Existing", slug="existing")
        self.client.force_login(self.msp_admin)
        resp = self.client.post(self._url(), {
            "name": "X", "slug": "existing", "wazuh_group": "",
        })
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "already in use")

    def test_duplicate_wazuh_group_rejected(self):
        Organization.objects.create(name="Existing", slug="existing", wazuh_group="shared")
        self.client.force_login(self.msp_admin)
        resp = self.client.post(self._url(), {
            "name": "X", "slug": "x", "wazuh_group": "shared",
        })
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "already assigned")


class SyncRoutingTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.msp = Organization.objects.create(name="Acme MSP", slug="acme-msp", is_msp=True)
        cls.acme = Organization.objects.create(
            name="Client Co", slug="client-co",
            managed_by=cls.msp, wazuh_group="clientco",
        )

    def test_agent_with_matching_group_routed_to_client(self):
        from unittest.mock import patch
        from django.core.management import call_command

        sample = {
            "id": "001", "name": "web-01", "status": "active", "ip": "10.0.0.1",
            "group": ["clientco"],
        }
        with patch("apps.soc.services.sync.WazuhClient") as MockClient:
            MockClient.return_value.agents.return_value = [sample]
            call_command("sync_agents")

        agent = SocAgent.objects.get(agent_id="001")
        self.assertEqual(agent.organization, self.acme)

    def test_unmatched_group_falls_back_to_arg(self):
        from unittest.mock import patch
        from django.core.management import call_command

        sample = {
            "id": "002", "name": "orphan-01", "status": "active",
            "group": ["unknown-group"],
        }
        with patch("apps.soc.services.sync.WazuhClient") as MockClient:
            MockClient.return_value.agents.return_value = [sample]
            call_command("sync_agents", "--organization", "acme-msp")

        agent = SocAgent.objects.get(agent_id="002")
        self.assertEqual(agent.organization, self.msp)
