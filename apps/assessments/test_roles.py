from datetime import date, timedelta

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.assessments.models import Assessment, ControlResult
from apps.catalog.models import Control
from apps.orgs.models import Membership, Organization

User = get_user_model()


class RoleTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.org = Organization.objects.create(name="Org", slug="org")

        cls.admin = User.objects.create_user("admin@example.com", password="pw")
        cls.assessor = User.objects.create_user("assessor@example.com", password="pw")
        cls.viewer = User.objects.create_user("viewer@example.com", password="pw")
        cls.outsider = User.objects.create_user("outsider@example.com", password="pw")

        Membership.objects.create(user=cls.admin, organization=cls.org, role=Membership.Role.ADMIN)
        Membership.objects.create(user=cls.assessor, organization=cls.org, role=Membership.Role.ASSESSOR)
        Membership.objects.create(user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER)

        cls.assessment = Assessment.objects.create(
            organization=cls.org, label="Baseline", created_by=cls.admin,
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=cls.assessment, control=c)
            for c in Control.objects.all()
        ])
        cls.result = cls.assessment.results.first()


class ViewerTests(RoleTestCase):
    def setUp(self):
        self.client.force_login(self.viewer)

    def test_can_view_assessment_detail(self):
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": self.assessment.pk}))
        self.assertEqual(resp.status_code, 200)

    def test_cannot_edit_control_result(self):
        resp = self.client.get(reverse("assessments:result_edit", kwargs={"pk": self.result.pk}))
        self.assertEqual(resp.status_code, 403)

    def test_cannot_create_assessment(self):
        resp = self.client.get(reverse("assessments:create"))
        self.assertEqual(resp.status_code, 403)

    def test_cannot_finalize(self):
        self.assessment.results.update(status="met")
        resp = self.client.post(reverse("assessments:finalize", kwargs={"pk": self.assessment.pk}))
        self.assertEqual(resp.status_code, 403)

    def test_detail_hides_edit_links(self):
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": self.assessment.pk}))
        self.assertFalse(resp.context["user_can_edit"])
        self.assertFalse(resp.context["user_can_admin"])
        self.assertNotContains(resp, "Finalize")


class AssessorTests(RoleTestCase):
    def setUp(self):
        self.client.force_login(self.assessor)

    def test_can_edit_control_result(self):
        resp = self.client.get(reverse("assessments:result_edit", kwargs={"pk": self.result.pk}))
        self.assertEqual(resp.status_code, 200)

    def test_can_create_assessment(self):
        resp = self.client.get(reverse("assessments:create"))
        self.assertEqual(resp.status_code, 200)

    def test_cannot_finalize(self):
        self.assessment.results.update(status="met")
        resp = self.client.post(reverse("assessments:finalize", kwargs={"pk": self.assessment.pk}))
        self.assertEqual(resp.status_code, 403)

    def test_detail_shows_edit_hides_finalize(self):
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": self.assessment.pk}))
        self.assertTrue(resp.context["user_can_edit"])
        self.assertFalse(resp.context["user_can_admin"])
        self.assertNotContains(resp, ">Finalize<")


class AdminTests(RoleTestCase):
    def setUp(self):
        self.client.force_login(self.admin)

    def test_can_edit_control_result(self):
        resp = self.client.get(reverse("assessments:result_edit", kwargs={"pk": self.result.pk}))
        self.assertEqual(resp.status_code, 200)

    def test_can_finalize(self):
        self.assessment.results.update(status="met")
        resp = self.client.post(reverse("assessments:finalize", kwargs={"pk": self.assessment.pk}))
        self.assertEqual(resp.status_code, 302)
        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, "finalized")

    def test_detail_shows_finalize(self):
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": self.assessment.pk}))
        self.assertTrue(resp.context["user_can_admin"])
        self.assertContains(resp, "Finalize")


class OutsiderTests(RoleTestCase):
    """A user with no membership in the org must not see or touch anything."""

    def setUp(self):
        self.client.force_login(self.outsider)

    def test_detail_404(self):
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": self.assessment.pk}))
        self.assertEqual(resp.status_code, 404)

    def test_edit_403(self):
        resp = self.client.get(reverse("assessments:result_edit", kwargs={"pk": self.result.pk}))
        self.assertEqual(resp.status_code, 403)

    def test_cannot_create_for_org(self):
        resp = self.client.post(reverse("assessments:create"), {
            "label": "Attack", "organization": self.org.pk, "carried_forward_from": "",
        })
        # Either 403 (dispatch) or 200 with form error; check the assessment was not created
        self.assertFalse(
            Assessment.objects.filter(label="Attack").exists(),
            "Outsider created an assessment in an org they don't belong to.",
        )
