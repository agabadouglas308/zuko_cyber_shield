from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.orgs.models import Membership, Organization
from apps.soc.models import ResponseAction, SocAlert

User = get_user_model()


def make_alert(org, **kwargs):
    return SocAlert.objects.create(
        fingerprint=f"fp-{timezone.now().timestamp()}-{kwargs.get('desc','a')[:3]}",
        timestamp=timezone.now(),
        rule_id="9999",
        rule_description=kwargs.get("desc", "test"),
        rule_level=kwargs.get("level", 10),
        wazuh_agent_id=kwargs.get("agent_id", "001"),
        agent_name="fedora",
        organization=org,
    )


class ResponseActionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.admin = User.objects.create_user("admin@example.com", password="pw")
        cls.assessor = User.objects.create_user("a@example.com", password="pw")
        cls.viewer = User.objects.create_user("v@example.com", password="pw")
        Membership.objects.create(
            user=cls.admin, organization=cls.org, role=Membership.Role.ADMIN,
        )
        Membership.objects.create(
            user=cls.assessor, organization=cls.org, role=Membership.Role.ASSESSOR,
        )
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )

    def setUp(self):
        self.alert = make_alert(self.org, agent_id="001")

    def _url(self, name, **kw):
        return reverse(f"soc:{name}", kwargs=kw)

    # -- permission checks -----------------------------------------------

    def test_anonymous_redirected(self):
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "isolate_host"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(ResponseAction.objects.count(), 0)

    def test_viewer_forbidden(self):
        self.client.force_login(self.viewer)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "isolate_host"},
        )
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(ResponseAction.objects.count(), 0)

    def test_assessor_forbidden(self):
        self.client.force_login(self.assessor)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "isolate_host"},
        )
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(ResponseAction.objects.count(), 0)

    def test_get_method_not_allowed(self):
        self.client.force_login(self.admin)
        resp = self.client.get(self._url("alert_respond", pk=self.alert.pk))
        self.assertEqual(resp.status_code, 405)

    # -- successful action ----------------------------------------------

    @patch("apps.soc.services.response.WazuhClient")
    def test_admin_isolates_host(self, MockClient):
        MockClient.return_value.put.return_value = {"data": {"affected_items": [{"id": "001"}]}}
        self.client.force_login(self.admin)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "isolate_host"},
            follow=True,
        )
        self.assertEqual(resp.status_code, 200)

        action = ResponseAction.objects.latest("id")
        self.assertEqual(action.action_type, "isolate_host")
        self.assertEqual(action.target, "001")
        self.assertEqual(action.status, ResponseAction.Status.SUCCESS)
        self.assertEqual(action.requested_by, self.admin)
        self.assertIsNotNone(action.completed_at)
        self.assertContains(resp, "succeeded")

    @patch("apps.soc.services.response.WazuhClient")
    def test_admin_blocks_ip(self, MockClient):
        MockClient.return_value.put.return_value = {"data": {"affected_items": []}}
        self.client.force_login(self.admin)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "block_ip", "target": "203.0.113.5"},
            follow=True,
        )
        action = ResponseAction.objects.latest("id")
        self.assertEqual(action.action_type, "block_ip")
        self.assertEqual(action.target, "203.0.113.5")
        self.assertEqual(action.status, ResponseAction.Status.SUCCESS)

    # -- failure handling ------------------------------------------------

    @patch("apps.soc.services.response.WazuhClient")
    def test_wazuh_failure_recorded(self, MockClient):
        from apps.soc.services import WazuhError
        MockClient.return_value.put.side_effect = WazuhError("command not configured")

        self.client.force_login(self.admin)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "isolate_host"},
            follow=True,
        )
        action = ResponseAction.objects.latest("id")
        self.assertEqual(action.status, ResponseAction.Status.FAILED)
        self.assertIn("not configured", action.error_message)
        self.assertContains(resp, "failed")

    def test_missing_target_rejected(self):
        self.client.force_login(self.admin)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "block_ip", "target": ""},
            follow=True,
        )
        self.assertEqual(ResponseAction.objects.count(), 0)
        self.assertContains(resp, "IP address is required")

    def test_invalid_action_type_rejected(self):
        self.client.force_login(self.admin)
        resp = self.client.post(
            self._url("alert_respond", pk=self.alert.pk),
            {"action_type": "nonsense"},
            follow=True,
        )
        self.assertEqual(ResponseAction.objects.count(), 0)


class ResponseHistoryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.viewer = User.objects.create_user("v@example.com", password="pw")
        cls.outsider = User.objects.create_user("o@example.com", password="pw")
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )

    def test_history_requires_login(self):
        self.client.logout()
        resp = self.client.get(reverse("soc:response_history", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 302)

    def test_outsider_404(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("soc:response_history", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 404)

    def test_empty_history(self):
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:response_history", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "No response actions")

    def test_history_shows_actions(self):
        ResponseAction.objects.create(
            organization=self.org,
            action_type=ResponseAction.ActionType.BLOCK_IP,
            target="203.0.113.5",
            status=ResponseAction.Status.SUCCESS,
            requested_by=self.viewer,
        )
        self.client.force_login(self.viewer)
        resp = self.client.get(reverse("soc:response_history", kwargs={"slug": self.org.slug}))
        self.assertContains(resp, "Block IP")
        self.assertContains(resp, "203.0.113.5")
