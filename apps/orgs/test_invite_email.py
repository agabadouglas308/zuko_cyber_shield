from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.orgs.models import Invitation, Membership, Organization

User = get_user_model()


class InviteEmailTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        cls.admin = User.objects.create_user(
            username="admin", email="admin@example.com", password="pw",
        )
        Membership.objects.create(
            user=cls.admin, organization=cls.org, role=Membership.Role.ADMIN,
        )

    def setUp(self):
        self.client.force_login(self.admin)

    def _invite(self, email="new@example.com", role="assessor"):
        return self.client.post(
            reverse("orgs:invite_create", kwargs={"slug": self.org.slug}),
            {"email": email, "role": role},
        )

    def test_invite_sends_email(self):
        self._invite()
        self.assertEqual(len(mail.outbox), 1)
        msg = mail.outbox[0]
        self.assertIn("new@example.com", msg.to)
        self.assertIn("Org A", msg.subject)
        self.assertIn("invited", msg.body.lower())

    def test_email_contains_accept_url(self):
        self._invite()
        msg = mail.outbox[0]
        inv = Invitation.objects.first()
        self.assertIn(inv.token, msg.body)
        self.assertIn("/invitations/", msg.body)

    @patch("apps.orgs.views.send_mail", side_effect=Exception("SMTP down"))
    def test_invite_succeeds_even_when_email_fails(self, mock_send):
        resp = self._invite()
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Invitation.objects.count(), 1)
        self.assertIn("/created/", resp.url)

    @patch("apps.orgs.views.send_mail", side_effect=Exception("SMTP down"))
    def test_email_failure_shows_warning_message(self, mock_send):
        resp = self.client.post(
            reverse("orgs:invite_create", kwargs={"slug": self.org.slug}),
            {"email": "new@example.com", "role": "assessor"},
            follow=True,
        )
        self.assertContains(resp, "Email delivery failed")
        self.assertContains(resp, "Backup link")

    def test_duplicate_invite_does_not_send_second_email(self):
        self._invite()
        self.assertEqual(len(mail.outbox), 1)
        self._invite()
        self.assertEqual(len(mail.outbox), 1)
