from datetime import date, timedelta

from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse

from apps.assessments.models import Assessment, ControlResult, POAMEntry
from apps.catalog.models import Control
from apps.orgs.models import AuditLog, Membership, Organization

User = get_user_model()


class AuthedTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        cls.user = User.objects.create_user("u1@example.com", password="pw")
        cls.org = Organization.objects.create(name="Org A", slug="org-a")
        Membership.objects.create(user=cls.user, organization=cls.org, role=Membership.Role.ADMIN)


class LoginRequiredTests(AuthedTestCase):
    def test_assessment_list_requires_login(self):
        resp = self.client.get(reverse("assessments:list"))
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)

    def test_assessment_detail_requires_login(self):
        a = Assessment.objects.create(organization=self.org, label="X", created_by=self.user)
        resp = self.client.get(reverse("assessments:detail", kwargs={"pk": a.pk}))
        self.assertEqual(resp.status_code, 302)

    def test_finalize_requires_login(self):
        a = Assessment.objects.create(organization=self.org, label="X", created_by=self.user)
        resp = self.client.post(reverse("assessments:finalize", kwargs={"pk": a.pk}))
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login/", resp.url)


class OrgScopingTests(AuthedTestCase):
    """A user must never see or edit another org's assessments."""

    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        # Second org with a second user — no membership overlap with cls.user
        cls.other_user = User.objects.create_user("u2@example.com", password="pw")
        cls.other_org = Organization.objects.create(name="Org B", slug="org-b")
        Membership.objects.create(user=cls.other_user, organization=cls.other_org)
        cls.other_assessment = Assessment.objects.create(
            organization=cls.other_org, label="B's assessment", created_by=cls.other_user,
        )

    def test_list_only_shows_users_own_assessments(self):
        self.client.force_login(self.user)
        mine = Assessment.objects.create(organization=self.org, label="Mine", created_by=self.user)
        resp = self.client.get(reverse("assessments:list"))
        self.assertEqual(resp.status_code, 200)
        self.assertIn(mine, resp.context["assessments"])
        self.assertNotIn(self.other_assessment, resp.context["assessments"])

    def test_detail_of_other_org_assessment_returns_404(self):
        self.client.force_login(self.user)
        resp = self.client.get(
            reverse("assessments:detail", kwargs={"pk": self.other_assessment.pk})
        )
        self.assertEqual(resp.status_code, 404)

    def test_cannot_edit_control_result_from_other_org(self):
        other_result = ControlResult.objects.create(
            assessment=self.other_assessment, control=Control.objects.first(),
        )
        self.client.force_login(self.user)
        resp = self.client.get(reverse("assessments:result_edit", kwargs={"pk": other_result.pk}))
        self.assertEqual(resp.status_code, 403)

    def test_cannot_finalize_other_org_assessment(self):
        self.client.force_login(self.user)
        resp = self.client.post(
            reverse("assessments:finalize", kwargs={"pk": self.other_assessment.pk})
        )
        self.assertEqual(resp.status_code, 404)


class AssessmentCreateTests(AuthedTestCase):
    def setUp(self):
        self.client.force_login(self.user)

    def test_create_populates_all_110_control_results(self):
        resp = self.client.post(reverse("assessments:create"), {
            "label": "Baseline", "organization": self.org.pk, "carried_forward_from": "",
        })
        self.assertEqual(resp.status_code, 302)
        a = Assessment.objects.latest("id")
        self.assertEqual(a.results.count(), 110)
        self.assertEqual(a.score(), 110)

    def test_create_writes_audit_entry(self):
        self.client.post(reverse("assessments:create"), {
            "label": "Baseline", "organization": self.org.pk, "carried_forward_from": "",
        })
        entry = AuditLog.objects.filter(action=AuditLog.Action.CREATE).first()
        self.assertIsNotNone(entry)
        self.assertEqual(entry.user, self.user)


class ControlEditTests(AuthedTestCase):
    def setUp(self):
        self.client.force_login(self.user)
        self.assessment = Assessment.objects.create(
            organization=self.org, label="Baseline", created_by=self.user,
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=self.assessment, control=c)
            for c in Control.objects.all()
        ])
        self.mfa = self.assessment.results.get(control__control_id="3.5.3")
        self.ac1 = self.assessment.results.get(control__control_id="3.1.1")

    def test_mark_met_updates_score(self):
        resp = self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "met", "narrative": "ok"},
        )
        self.assertEqual(resp.status_code, 302)
        self.ac1.refresh_from_db()
        self.assertEqual(self.ac1.status, "met")

    def test_mark_not_met_requires_poam_fields(self):
        resp = self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "not_met", "narrative": "missing"},
        )
        self.assertEqual(resp.status_code, 200)  # form re-rendered with errors
        self.assertContains(resp, "Required when status is Not Met")
        self.ac1.refresh_from_db()
        self.assertEqual(self.ac1.status, "not_assessed")

    def test_mark_not_met_creates_poam(self):
        target = (date.today() + timedelta(days=60)).isoformat()
        resp = self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {
                "status": "not_met",
                "narrative": "gap",
                "remediation": "fix it",
                "owner": "IT",
                "target_date": target,
            },
        )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(POAMEntry.objects.filter(result=self.ac1).exists())

    def test_partial_only_valid_on_special_controls(self):
        # 3.1.1 has no partial_rule — must reject
        resp = self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "partial", "narrative": "half"},
        )
        self.assertEqual(resp.status_code, 200)
        self.ac1.refresh_from_db()
        self.assertEqual(self.ac1.status, "not_assessed")

    def test_partial_valid_on_mfa(self):
        resp = self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.mfa.pk}),
            {"status": "partial", "narrative": "remote only"},
        )
        self.assertEqual(resp.status_code, 302)
        self.mfa.refresh_from_db()
        self.assertEqual(self.mfa.status, "partial")

    def test_edit_writes_audit_entry_with_diff(self):
        self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "met", "narrative": "ok"},
        )
        entry = AuditLog.objects.filter(object_type="ControlResult").latest("id")
        self.assertIn("status", entry.changes)
        self.assertEqual(entry.changes["status"]["to"], "met")

    def test_no_change_produces_no_audit_entry(self):
        # First save creates entry
        self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "met", "narrative": "ok"},
        )
        before = AuditLog.objects.count()
        # Save identical values again
        self.client.post(
            reverse("assessments:result_edit", kwargs={"pk": self.ac1.pk}),
            {"status": "met", "narrative": "ok"},
        )
        self.assertEqual(AuditLog.objects.count(), before)


class FinalizeTests(AuthedTestCase):
    def setUp(self):
        self.client.force_login(self.user)
        self.assessment = Assessment.objects.create(
            organization=self.org, label="Baseline", created_by=self.user,
        )
        ControlResult.objects.bulk_create([
            ControlResult(assessment=self.assessment, control=c, status="met")
            for c in Control.objects.all()
        ])

    def test_finalize_succeeds_when_complete(self):
        resp = self.client.post(
            reverse("assessments:finalize", kwargs={"pk": self.assessment.pk})
        )
        self.assertEqual(resp.status_code, 302)
        self.assessment.refresh_from_db()
        self.assertEqual(self.assessment.status, "finalized")
        self.assertEqual(self.assessment.snapshots.count(), 1)

    def test_finalize_blocked_with_unassessed_controls(self):
        self.assessment.results.filter(control__control_id="3.1.1").update(status="not_assessed")
        resp = self.client.post(
            reverse("assessments:finalize", kwargs={"pk": self.assessment.pk}),
            follow=True,
        )
        self.assessment.refresh_from_db()
        self.assertNotEqual(self.assessment.status, "finalized")
        self.assertContains(resp, "Cannot finalize")

    def test_finalize_blocked_when_not_met_has_no_poam(self):
        self.assessment.results.filter(control__control_id="3.1.1").update(status="not_met")
        resp = self.client.post(
            reverse("assessments:finalize", kwargs={"pk": self.assessment.pk}),
            follow=True,
        )
        self.assessment.refresh_from_db()
        self.assertNotEqual(self.assessment.status, "finalized")
        self.assertContains(resp, "POA")
