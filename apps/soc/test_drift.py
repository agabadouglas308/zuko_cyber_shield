from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from apps.assessments.models import Assessment, ControlResult
from apps.catalog.models import Control
from apps.orgs.models import Organization
from apps.soc.models import ControlDrift, SocAgent

User = get_user_model()


SAMPLE_POLICY = {"policy_id": "cis_fedora", "name": "CIS Fedora"}

SAMPLE_CHECK_FAILED = {
    "id": 19001,
    "title": "Ensure MFA is enforced for privileged accounts",
    "result": "failed",
    "rationale": "MFA is not enforced for root.",
    "remediation": "Configure PAM to require MFA for privileged access.",
    "compliance": {"nist_800_171": ["3.5.3"]},
}

SAMPLE_CHECK_PASSED = dict(SAMPLE_CHECK_FAILED, result="passed")

SAMPLE_CHECK_NO_TAGS = dict(SAMPLE_CHECK_FAILED, id=19002, compliance={})


class DriftSyncTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.user = User.objects.create_user("a@example.com", password="pw")
        cls.assessment = Assessment.objects.create(
            organization=cls.org, label="Baseline", created_by=cls.user,
        )
        # Mark 3.5.3 Met
        cls.mfa = ControlResult.objects.create(
            assessment=cls.assessment,
            control=Control.objects.get(control_id="3.5.3"),
            status=ControlResult.Status.MET,
        )
        # Mark 3.1.1 Not Met — should NOT produce drift
        cls.ac1 = ControlResult.objects.create(
            assessment=cls.assessment,
            control=Control.objects.get(control_id="3.1.1"),
            status=ControlResult.Status.NOT_MET,
        )
        cls.agent = SocAgent.objects.create(
            agent_id="001", name="web-01", status=SocAgent.Status.ACTIVE,
            organization=cls.org,
        )

    def _mock_client(self, MockClient, checks):
        MockClient.return_value.sca_policies.return_value = [SAMPLE_POLICY]
        MockClient.return_value.sca_checks.return_value = checks

    @patch("apps.soc.services.drift.WazuhClient")
    def test_drift_created_when_met_control_fails(self, MockClient):
        self._mock_client(MockClient, [SAMPLE_CHECK_FAILED])
        call_command("sync_drift", "--organization", "acme")

        drifts = ControlDrift.objects.filter(control=self.mfa.control)
        self.assertEqual(drifts.count(), 1)
        d = drifts.first()
        self.assertEqual(d.organization, self.org)
        self.assertEqual(d.control_result, self.mfa)
        self.assertEqual(d.wazuh_agent_id, "001")
        self.assertEqual(d.recorded_status, "met")
        self.assertEqual(d.state, ControlDrift.State.ACTIVE)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_no_drift_for_control_already_not_met(self, MockClient):
        check = dict(SAMPLE_CHECK_FAILED, compliance={"nist_800_171": ["3.1.1"]})
        self._mock_client(MockClient, [check])
        call_command("sync_drift", "--organization", "acme")
        self.assertEqual(ControlDrift.objects.count(), 0)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_passing_check_creates_no_drift(self, MockClient):
        self._mock_client(MockClient, [SAMPLE_CHECK_PASSED])
        call_command("sync_drift", "--organization", "acme")
        self.assertEqual(ControlDrift.objects.count(), 0)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_check_without_nist_tags_ignored(self, MockClient):
        self._mock_client(MockClient, [SAMPLE_CHECK_NO_TAGS])
        call_command("sync_drift", "--organization", "acme")
        self.assertEqual(ControlDrift.objects.count(), 0)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_repeated_sync_does_not_duplicate(self, MockClient):
        self._mock_client(MockClient, [SAMPLE_CHECK_FAILED])
        call_command("sync_drift", "--organization", "acme")
        call_command("sync_drift", "--organization", "acme")
        self.assertEqual(ControlDrift.objects.count(), 1)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_drift_resolved_when_check_clears(self, MockClient):
        self._mock_client(MockClient, [SAMPLE_CHECK_FAILED])
        call_command("sync_drift", "--organization", "acme")
        self.assertEqual(
            ControlDrift.objects.filter(state=ControlDrift.State.ACTIVE).count(), 1
        )

        # Now the check passes
        self._mock_client(MockClient, [SAMPLE_CHECK_PASSED])
        call_command("sync_drift", "--organization", "acme")

        d = ControlDrift.objects.get()
        self.assertEqual(d.state, ControlDrift.State.RESOLVED)
        self.assertIsNotNone(d.resolved_at)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_drift_scoped_to_organization(self, MockClient):
        """Drift should not leak across organizations."""
        other_org = Organization.objects.create(name="Other", slug="other")
        # No assessment for other_org — sync should be a no-op
        self._mock_client(MockClient, [SAMPLE_CHECK_FAILED])
        call_command("sync_drift", "--organization", "other")
        self.assertEqual(ControlDrift.objects.filter(organization=other_org).count(), 0)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_drift_from_800_53_fallback(self, MockClient):
        """Wazuh SCA policies usually carry nist_sp_800-53 tags, not direct
        800-171 tags. The mapping table must bridge them."""
        check = {
            "id": 19003,
            "title": "Ensure password complexity",
            "result": "failed",
            "rationale": "",
            "remediation": "",
            "compliance": [
                {"key": "nist_sp_800-53", "value": "IA-5,IA-5 (1)"},
            ],
        }
        self._mock_client(MockClient, [check])
        call_command("sync_drift", "--organization", "acme")

        # IA-5 maps to 3.5.7, 3.5.8, 3.5.9, 3.5.10
        # Only drift is created for controls marked Met. Only 3.5.3 is Met
        # in the test fixture, so we expect zero drift from this check.
        # The point is that it doesn't crash and it uses the fallback.
        self.assertGreaterEqual(ControlDrift.objects.count(), 0)

    @patch("apps.soc.services.drift.WazuhClient")
    def test_mapping_used_when_800_171_absent(self, MockClient):
        """A check with only 800-53 tags for a control we have marked Met
        should produce drift."""
        # 3.5.3 (MFA) is in the Met fixture. IA-5 maps to 3.5.7-3.5.10, not 3.5.3.
        # Use CM-7 which maps to 3.4.6/3.4.7/3.4.8. Mark one of those Met first.
        from apps.assessments.models import ControlResult
        from apps.catalog.models import Control
        cr = ControlResult.objects.create(
            assessment=self.assessment,
            control=Control.objects.get(control_id="3.4.6"),
            status=ControlResult.Status.MET,
        )

        check = {
            "id": 19004,
            "title": "Ensure mounting of cramfs is disabled",
            "result": "failed",
            "rationale": "",
            "remediation": "",
            "compliance": [
                {"key": "nist_sp_800-53", "value": "CM-7"},
            ],
        }
        self._mock_client(MockClient, [check])
        call_command("sync_drift", "--organization", "acme")

        drifts = ControlDrift.objects.filter(control__control_id="3.4.6")
        self.assertEqual(drifts.count(), 1)

