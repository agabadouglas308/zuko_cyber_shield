from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from apps.orgs.models import AuditLog, Invitation, Membership, Organization

User = get_user_model()


class InviteTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        cls.admin = User.objects.create_user(
            username="admin", email="admin@example.com", password="pw",
        )
        cls.outsider = User.objects.create_user(
            username="outsider", email="new@example.com", password="pw",
        )
        Membership.objects.create(user=cls.admin, organization=cls.org, role=Membership.Role.ADMIN)

    def setUp(self):
        self.client.force_login(self.admin)

    def _create_invite(self, email="new@example.com", role="assessor"):
        return self.client.post(
            reverse("orgs:invite_create", kwargs={"slug": self.org.slug}),
            {"email": email, "role": role},
        )

    # ---- creation -------------------------------------------------------

    def test_admin_can_create_invite(self):
        resp = self._create_invite()
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Invitation.objects.count(), 1)
        inv = Invitation.objects.first()
        self.assertEqual(inv.email, "new@example.com")
        self.assertEqual(inv.role, "assessor")
        self.assertTrue(inv.is_pending)

    def test_invite_writes_audit_entry(self):
        self._create_invite()
        entry = AuditLog.objects.filter(object_type="Invitation").first()
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, self.admin)

    def test_cannot_invite_existing_member(self):
        self._create_invite(email="admin@example.com")
        self.assertEqual(Invitation.objects.count(), 0)

    def test_cannot_duplicate_pending_invite(self):
        self._create_invite()
        self._create_invite()
        self.assertEqual(Invitation.objects.count(), 1)

    # ---- non-admin blocked ----------------------------------------------

    def test_non_admin_cannot_view_members_page(self):
        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("orgs:members", kwargs={"slug": self.org.slug}))
        self.assertEqual(resp.status_code, 403)

    def test_non_admin_cannot_create_invite(self):
        self.client.force_login(self.outsider)
        resp = self._create_invite()
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(Invitation.objects.count(), 0)

    # ---- acceptance -----------------------------------------------------

    def test_accept_creates_membership(self):
        self._create_invite()
        inv = Invitation.objects.first()

        self.client.force_login(self.outsider)
        resp = self.client.post(reverse("orgs:invite_accept", kwargs={"token": inv.token}))
        self.assertEqual(resp.status_code, 302)

        inv.refresh_from_db()
        self.assertTrue(inv.is_accepted)
        self.assertEqual(inv.accepted_by, self.outsider)
        self.assertTrue(
            Membership.objects.filter(user=self.outsider, organization=self.org).exists()
        )

    def test_accept_writes_audit_entry(self):
        self._create_invite()
        inv = Invitation.objects.first()
        self.client.force_login(self.outsider)
        self.client.post(reverse("orgs:invite_accept", kwargs={"token": inv.token}))
        entry = AuditLog.objects.filter(object_type="Membership").first()
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, self.outsider)

    def test_double_accept_is_rejected(self):
        self._create_invite()
        inv = Invitation.objects.first()

        self.client.force_login(self.outsider)
        self.client.post(reverse("orgs:invite_accept", kwargs={"token": inv.token}))

        # Second attempt on the same token
        resp = self.client.get(reverse("orgs:invite_accept", kwargs={"token": inv.token}))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "already been accepted")

    def test_expired_invite_is_rejected(self):
        self._create_invite()
        inv = Invitation.objects.first()
        inv.expires_at = timezone.now() - timedelta(days=1)
        inv.save(update_fields=["expires_at"])

        self.client.force_login(self.outsider)
        resp = self.client.get(reverse("orgs:invite_accept", kwargs={"token": inv.token}))
        self.assertContains(resp, "expired")

    def test_unauthenticated_accept_redirects_to_login(self):
        self._create_invite()
        inv = Invitation.objects.first()
        self.client.logout()
        resp = self.client.get(reverse("orgs:invite_accept", kwargs={"token": inv.token}))
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)

    # ---- revocation -----------------------------------------------------

    def test_admin_can_revoke_pending_invite(self):
        self._create_invite()
        inv = Invitation.objects.first()
        resp = self.client.post(
            reverse("orgs:invite_revoke", kwargs={"slug": self.org.slug, "token": inv.token})
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Invitation.objects.count(), 0)

    def test_cannot_revoke_accepted_invite(self):
        self._create_invite()
        inv = Invitation.objects.first()
        inv.accepted_at = timezone.now()
        inv.accepted_by = self.admin
        inv.save()

        self.client.post(
            reverse("orgs:invite_revoke", kwargs={"slug": self.org.slug, "token": inv.token})
        )
        self.assertEqual(Invitation.objects.count(), 1)
