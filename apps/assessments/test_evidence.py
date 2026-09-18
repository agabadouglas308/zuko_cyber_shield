import io

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.assessments.models import Assessment, ControlResult, Evidence
from apps.catalog.models import Control
from apps.orgs.models import AuditLog, Membership, Organization

User = get_user_model()


class EvidenceTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.user = User.objects.create_user("u1@example.com", password="pw")
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        Membership.objects.create(
            user=cls.user, organization=cls.org, role=Membership.Role.ASSESSOR,
        )
        cls.assessment = Assessment.objects.create(
            organization=cls.org, label="Baseline", created_by=cls.user,
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=cls.assessment, control=c)
            for c in Control.objects.all()
        ])
        cls.result = cls.assessment.results.first()

    def setUp(self):
        self.client.force_login(self.user)

    def _file(self, name="policy.pdf", content=b"fake pdf bytes"):
        return SimpleUploadedFile(name, content, content_type="application/pdf")

    def test_upload_requires_login(self):
        self.client.logout()
        resp = self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file()},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)
        self.assertEqual(Evidence.objects.count(), 0)

    def test_upload_succeeds(self):
        resp = self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file(), "caption": "Policy doc"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Evidence.objects.count(), 1)
        e = Evidence.objects.first()
        self.assertEqual(e.caption, "Policy doc")
        self.assertEqual(e.uploaded_by, self.user)

    def test_upload_rejects_disallowed_extension(self):
        bad = SimpleUploadedFile("malware.exe", b"MZ\x90", content_type="application/octet-stream")
        resp = self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": bad},
            follow=True,
        )
        self.assertEqual(Evidence.objects.count(), 0)
        self.assertContains(resp, "not allowed")

    def test_upload_rejects_oversize_file(self):
        big = SimpleUploadedFile("big.pdf", b"x" * (11 * 1024 * 1024), content_type="application/pdf")
        resp = self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": big},
            follow=True,
        )
        self.assertEqual(Evidence.objects.count(), 0)
        self.assertContains(resp, "too large")

    def test_upload_writes_audit_entry(self):
        self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file(), "caption": "Policy"},
        )
        entry = AuditLog.objects.filter(object_type="Evidence").first()
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, self.user)

    def test_delete_removes_file_and_writes_audit(self):
        self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file()},
        )
        e = Evidence.objects.first()
        resp = self.client.post(reverse("assessments:evidence_delete", kwargs={"pk": e.pk}))
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(Evidence.objects.count(), 0)
        entry = AuditLog.objects.filter(object_type="Evidence", action="delete").first()
        self.assertIsNotNone(entry)

    def test_serve_requires_org_membership(self):
        self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file()},
        )
        e = Evidence.objects.first()

        # Second user in a different org
        other_user = User.objects.create_user("u2@example.com", password="pw")
        other_org = Organization.objects.create(name="Org B", slug="org-b")
        Membership.objects.create(user=other_user, organization=other_org)
        self.client.force_login(other_user)

        resp = self.client.get(reverse("assessments:evidence_serve", kwargs={"pk": e.pk}))
        self.assertEqual(resp.status_code, 404)

    def test_serve_returns_file_to_member(self):
        self.client.post(
            reverse("assessments:evidence_upload", kwargs={"pk": self.result.pk}),
            {"file": self._file()},
        )
        e = Evidence.objects.first()
        resp = self.client.get(reverse("assessments:evidence_serve", kwargs={"pk": e.pk}))
        self.assertEqual(resp.status_code, 200)
