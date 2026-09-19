from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.test import TestCase

from apps.assessments.derivation import apply_derived_status, derive_control_status
from apps.assessments.models import Assessment, ControlResult, ObjectiveResult
from apps.catalog.models import Control
from apps.orgs.models import Organization

User = get_user_model()

SAT = ObjectiveResult.Result.SATISFIED
OTS = ObjectiveResult.Result.OTHER_THAN_SATISFIED
NA = ObjectiveResult.Result.NOT_APPLICABLE
NAT = ObjectiveResult.Result.NOT_ASSESSED


class DerivationTestCase(TestCase):
    @classmethod
    def setUpTestData(cls):
        call_command("seed_catalog", "--strict", verbosity=0)
        org = Organization.objects.create(name="Org", slug="org")
        user = User.objects.create_user("u@example.com", password="pw")
        cls.assessment = Assessment.objects.create(
            organization=org, label="Baseline", created_by=user,
        )

    def _make_result(self, control_id):
        control = Control.objects.get(control_id=control_id)
        cr = ControlResult.objects.create(assessment=self.assessment, control=control)
        return cr

    def _set_objectives(self, cr, mapping):
        """mapping = {'3.5.3[a]': 'satisfied', ...}"""
        for obj_id, val in mapping.items():
            ObjectiveResult.objects.create(
                control_result=cr, objective_id=obj_id, result=val,
            )
        return cr

    # ---------- MFA (4 objectives, partial_rule='mfa') ----------

    def test_mfa_all_satisfied_is_met(self):
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": SAT, "3.5.3[b]": SAT, "3.5.3[c]": SAT, "3.5.3[d]": SAT,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.MET)

    def test_mfa_d_not_satisfied_is_partial(self):
        """The classic partial case: MFA covers privileged but not general users."""
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": SAT, "3.5.3[b]": SAT, "3.5.3[c]": SAT, "3.5.3[d]": OTS,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.PARTIAL)

    def test_mfa_b_not_satisfied_is_not_met(self):
        """If local privileged MFA is missing, the partial rule doesn't apply."""
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": SAT, "3.5.3[b]": OTS, "3.5.3[c]": SAT, "3.5.3[d]": OTS,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NOT_MET)

    def test_mfa_a_not_satisfied_is_not_met(self):
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": OTS, "3.5.3[b]": SAT, "3.5.3[c]": SAT, "3.5.3[d]": OTS,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NOT_MET)

    def test_mfa_all_not_assessed(self):
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": NAT, "3.5.3[b]": NAT, "3.5.3[c]": NAT, "3.5.3[d]": NAT,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NOT_ASSESSED)

    def test_mfa_all_na(self):
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": NA, "3.5.3[b]": NA, "3.5.3[c]": NA, "3.5.3[d]": NA,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NA)

    # ---------- FIPS (1 objective, partial_rule='fips') ----------

    def test_fips_satisfied_is_met(self):
        cr = self._make_result("3.13.11")
        self._set_objectives(cr, {"3.13.11[a]": SAT})
        self.assertEqual(derive_control_status(cr), ControlResult.Status.MET)

    def test_fips_partial_flag_is_partial(self):
        cr = self._make_result("3.13.11")
        ObjectiveResult.objects.create(
            control_result=cr, objective_id="3.13.11[a]",
            result=SAT, is_partial=True,
        )
        self.assertEqual(derive_control_status(cr), ControlResult.Status.PARTIAL)

    def test_fips_other_than_satisfied_is_not_met(self):
        cr = self._make_result("3.13.11")
        self._set_objectives(cr, {"3.13.11[a]": OTS})
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NOT_MET)

    # ---------- Normal control (no partial rule) ----------

    def test_normal_all_satisfied_is_met(self):
        cr = self._make_result("3.1.1")
        self._set_objectives(cr, {
            f"3.1.1[{l}]": SAT for l in "abcdef"
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.MET)

    def test_normal_any_failed_is_not_met(self):
        cr = self._make_result("3.1.1")
        mapping = {f"3.1.1[{l}]": SAT for l in "abcdef"}
        mapping["3.1.1[d]"] = OTS
        self._set_objectives(cr, mapping)
        self.assertEqual(derive_control_status(cr), ControlResult.Status.NOT_MET)

    # ---------- N/A mixing ----------

    def test_na_and_satisfied_is_met(self):
        """Mixed NA + Satisfied should still be Met (all non-NA are satisfied)."""
        cr = self._make_result("3.1.1")
        self._set_objectives(cr, {
            "3.1.1[a]": SAT,
            "3.1.1[b]": NA,
            "3.1.1[c]": SAT,
            "3.1.1[d]": SAT,
            "3.1.1[e]": NA,
            "3.1.1[f]": SAT,
        })
        self.assertEqual(derive_control_status(cr), ControlResult.Status.MET)

    # ---------- Signal behavior ----------

    def test_saving_objective_updates_control_status(self):
        cr = self._make_result("3.5.3")
        self._set_objectives(cr, {
            "3.5.3[a]": SAT, "3.5.3[b]": SAT, "3.5.3[c]": SAT, "3.5.3[d]": SAT,
        })
        cr.refresh_from_db()
        self.assertEqual(cr.status, ControlResult.Status.MET)

        # Now flip [d] to OTS — saving the ObjectiveResult should trigger a re-derive
        obj_d = cr.objective_results.get(objective_id="3.5.3[d]")
        obj_d.result = OTS
        obj_d.save()

        cr.refresh_from_db()
        self.assertEqual(cr.status, ControlResult.Status.PARTIAL)

    def test_control_without_objectives_returns_none(self):
        """Controls with no objectives have no derived status."""
        # Remove objectives from a control temporarily
        c = Control.objects.get(control_id="3.1.1")
        saved = c.objectives
        c.objectives = []
        c.save()

        cr = self._make_result("3.1.1")
        try:
            self.assertIsNone(derive_control_status(cr))
        finally:
            c.objectives = saved
            c.save()
