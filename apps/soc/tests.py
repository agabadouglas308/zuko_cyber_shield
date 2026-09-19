from unittest.mock import patch

from django.core.management import call_command
from django.test import TestCase

from apps.orgs.models import Organization
from apps.soc.models import SocAgent, SyncRun


SAMPLE_AGENT = {
    "id": "001",
    "name": "web-server-01",
    "ip": "10.0.0.11",
    "status": "active",
    "version": "Wazuh v4.14.7",
    "os": {"name": "Ubuntu", "version": "22.04"},
    "lastKeepAlive": "2026-09-19T12:00:00Z",
    "group": ["acme"],
}


class SyncAgentsTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_sync_creates_agent(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "acme")

        self.assertEqual(SocAgent.objects.count(), 1)
        a = SocAgent.objects.get()
        self.assertEqual(a.agent_id, "001")
        self.assertEqual(a.name, "web-server-01")
        self.assertEqual(a.ip, "10.0.0.11")
        self.assertEqual(a.status, SocAgent.Status.ACTIVE)
        self.assertEqual(a.os_name, "Ubuntu")
        self.assertEqual(a.wazuh_group, "acme")
        self.assertEqual(a.organization, self.org)

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_sync_is_idempotent(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "acme")
        call_command("sync_agents", "--organization", "acme")
        self.assertEqual(SocAgent.objects.count(), 1)

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_sync_updates_existing(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "acme")

        updated = dict(SAMPLE_AGENT, status="disconnected", ip="10.0.0.99")
        MockClient.return_value.agents.return_value = [updated]
        call_command("sync_agents", "--organization", "acme")

        a = SocAgent.objects.get()
        self.assertEqual(a.status, SocAgent.Status.DISCONNECTED)
        self.assertEqual(a.ip, "10.0.0.99")

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_sync_records_syncrun(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "acme")

        run = SyncRun.objects.latest("id")
        self.assertEqual(run.status, SyncRun.Status.SUCCESS)
        self.assertEqual(run.agents_seen, 1)
        self.assertEqual(run.agents_added, 1)
        self.assertEqual(run.agents_updated, 0)
        self.assertIsNotNone(run.finished_at)

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_dry_run_writes_nothing(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "acme", "--dry-run")
        self.assertEqual(SocAgent.objects.count(), 0)
        self.assertEqual(SyncRun.objects.count(), 0)

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_handles_wazuh_error(self, MockClient):
        from apps.soc.services import WazuhError
        MockClient.return_value.agents.side_effect = WazuhError("unreachable")

        call_command("sync_agents", "--organization", "acme")

        run = SyncRun.objects.latest("id")
        self.assertEqual(run.status, SyncRun.Status.FAILED)
        self.assertIn("unreachable", run.error_message)

    @patch("apps.soc.management.commands.sync_agents.WazuhClient")
    def test_bad_org_slug_aborts(self, MockClient):
        MockClient.return_value.agents.return_value = [SAMPLE_AGENT]
        call_command("sync_agents", "--organization", "does-not-exist")
        self.assertEqual(SocAgent.objects.count(), 0)
        self.assertEqual(SyncRun.objects.count(), 0)
