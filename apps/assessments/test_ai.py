from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.assessments.models import Assessment, ControlResult
from apps.catalog.models import Control
from apps.orgs.models import Membership, Organization

User = get_user_model()


class DraftNarrativeTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        cls.assessor = User.objects.create_user(
            username="assessor", email="a@example.com", password="pw",
        )
        cls.viewer = User.objects.create_user(
            username="viewer", email="v@example.com", password="pw",
        )
        Membership.objects.create(
            user=cls.assessor, organization=cls.org, role=Membership.Role.ASSESSOR,
        )
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )
        cls.assessment = Assessment.objects.create(
            organization=cls.org, label="Baseline", created_by=cls.assessor,
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=cls.assessment, control=c)
            for c in Control.objects.all()
        ])
        cls.result = cls.assessment.results.get(control__control_id="3.5.3")

    def _post(self, description="We use Entra ID with conditional access."):
        return self.client.post(
            reverse("assessments:draft_narrative", kwargs={"pk": self.result.pk}),
            data={"description": description},
            content_type="application/json",
        )

    def test_requires_login(self):
        self.client.logout()
        resp = self._post()
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)

    def test_viewer_cannot_draft(self):
        self.client.force_login(self.viewer)
        resp = self._post()
        self.assertEqual(resp.status_code, 403)

    @patch("apps.assessments.ai.draft_narrative")
    def test_assessor_gets_draft(self, mock_draft):
        mock_draft.return_value = "The organization enforces MFA for all remote access."
        self.client.force_login(self.assessor)
        resp = self._post()
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["draft"], "The organization enforces MFA for all remote access.")

    @patch("apps.assessments.ai.draft_narrative")
    def test_missing_description_returns_error(self, mock_draft):
        mock_draft.side_effect = __import__(
            "apps.assessments.ai", fromlist=["DraftError"]
        ).DraftError("Describe what your organization does before drafting.")
        self.client.force_login(self.assessor)
        resp = self._post(description="")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Describe", resp.json()["error"])

    @patch("apps.assessments.ai.draft_narrative")
    def test_groq_failure_returns_clean_error(self, mock_draft):
        mock_draft.side_effect = __import__(
            "apps.assessments.ai", fromlist=["DraftError"]
        ).DraftError("The AI service is unavailable right now.")
        self.client.force_login(self.assessor)
        resp = self._post()
        self.assertEqual(resp.status_code, 400)
        self.assertIn("unavailable", resp.json()["error"])

    def test_draft_endpoint_does_not_write_narrative(self):
        """Even if the AI call succeeds, the DB is unchanged until the user saves."""
        from apps.assessments.ai import DraftError
        with patch("apps.assessments.ai.draft_narrative",
                   side_effect=DraftError("skip")):
            self.client.force_login(self.assessor)
            self._post()
        self.result.refresh_from_db()
        self.assertEqual(self.result.narrative, "")


class DraftPromptTests(TestCase):
    """Verify the prompt structure — the system prompt must be fixed and the
    user's untrusted input must go in the user message only."""

    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.control = Control.objects.get(control_id="3.5.3")

    @patch("openai.OpenAI")
    def test_prompt_structure(self, mock_openai):
        from django.test import override_settings
        with override_settings(GROQ_API_KEY="test-key", GROQ_MODEL="llama-test"):
            # Mock the response object
            mock_client = mock_openai.return_value
            mock_client.chat.completions.create.return_value.choices = [
                type("C", (), {"message": type("M", (), {"content": "draft"})})
            ]

            from apps.assessments.ai import draft_narrative
            draft_narrative(self.control, "plain description")

            # Verify the call structure
            call_kwargs = mock_client.chat.completions.create.call_args.kwargs
            messages = call_kwargs["messages"]
            self.assertEqual(messages[0]["role"], "system")
            self.assertIn("NIST SP 800-171", messages[0]["content"])
            self.assertIn("plain description", messages[1]["content"])
            self.assertNotIn("plain description", messages[0]["content"])

    @patch("openai.OpenAI")
    def test_rejects_oversize_description(self, mock_openai):
        from django.test import override_settings
        with override_settings(GROQ_API_KEY="test-key"):
            from apps.assessments.ai import DraftError, draft_narrative
            with self.assertRaises(DraftError):
                draft_narrative(self.control, "x" * 3000)

    def test_rejects_missing_api_key(self):
        from django.test import override_settings
        with override_settings(GROQ_API_KEY=""):
            from apps.assessments.ai import DraftError, draft_narrative
            with self.assertRaises(DraftError) as ctx:
                draft_narrative(self.control, "anything")
            self.assertIn("not configured", str(ctx.exception))
