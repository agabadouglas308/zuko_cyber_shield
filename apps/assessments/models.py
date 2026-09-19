from django.conf import settings
from django.db import models
from django.utils import timezone

from apps.catalog.models import Control


class Assessment(models.Model):
    class Status(models.TextChoices):
        DRAFT = "draft", "Draft"
        IN_PROGRESS = "in_progress", "In Progress"
        FINALIZED = "finalized", "Finalized"

    organization = models.ForeignKey(
        "orgs.Organization", on_delete=models.CASCADE, related_name="assessments"
    )
    label = models.CharField(max_length=200)
    status = models.CharField(max_length=16, choices=Status.choices, default=Status.DRAFT)
    carried_forward_from = models.ForeignKey(
        "self", null=True, blank=True, on_delete=models.SET_NULL,
        related_name="carried_forward_to",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    finalized_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.organization.slug} / {self.label}"

    def score(self):
        from .scoring import compute_sprs_score
        return compute_sprs_score(self.results.select_related("control"))

    def progress(self):
        return {
            row["status"]: row["n"]
            for row in self.results.values("status").annotate(n=models.Count("id"))
        }

    def is_complete(self):
        return not self.results.filter(
            status=ControlResult.Status.NOT_ASSESSED
        ).exists()

    def copy_forward(self, label, user):
        new = Assessment.objects.create(
            organization=self.organization,
            label=label,
            carried_forward_from=self,
            created_by=user,
        )
        ControlResult.objects.bulk_create([
            ControlResult(
                assessment=new,
                control=r.control,
                status=r.status,
                narrative=r.narrative,
            )
            for r in self.results.select_related("control")
        ])
        return new

    def finalize(self, user, reason=None):
        if not self.is_complete():
            raise ValueError("Cannot finalize: unassessed controls remain.")
        gaps = self.results.filter(status=ControlResult.Status.NOT_MET)
        missing = gaps.filter(poam__isnull=True)
        if missing.exists():
            raise ValueError(
                f"Cannot finalize: {missing.count()} NOT_MET control(s) have no POA&M entry."
            )
        self.status = self.Status.FINALIZED
        self.finalized_at = timezone.now()
        self.save(update_fields=["status", "finalized_at"])
        return ScoreSnapshot.objects.create(
            assessment=self,
            score=self.score(),
            reason=reason or ScoreSnapshot.Reason.FINALIZED,
            recorded_by=user,
        )


class ControlResult(models.Model):
    class Status(models.TextChoices):
        NOT_ASSESSED = "not_assessed", "Not Assessed"
        MET = "met", "Met"
        NOT_MET = "not_met", "Not Met"
        PARTIAL = "partial", "Partially Met"
        NA = "na", "Not Applicable"

    assessment = models.ForeignKey(Assessment, on_delete=models.CASCADE, related_name="results")
    control = models.ForeignKey(Control, on_delete=models.PROTECT, related_name="results")

    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.NOT_ASSESSED
    )
    narrative = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )

    class Meta:
        unique_together = [("assessment", "control")]
        ordering = ["control__family__order", "control__order"]

    def __str__(self):
        return f"{self.assessment.label} / {self.control.control_id}"

    def clean(self):
        from django.core.exceptions import ValidationError
        if self.status == self.Status.PARTIAL and not self.control.partial_rule:
            raise ValidationError(
                f"Control {self.control.control_id} does not support partial status."
            )


class Evidence(models.Model):
    result = models.ForeignKey(ControlResult, on_delete=models.CASCADE, related_name="evidence")
    file = models.FileField(upload_to="evidence/%Y/%m/")
    caption = models.CharField(max_length=255, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )


class POAMEntry(models.Model):
    result = models.OneToOneField(ControlResult, on_delete=models.CASCADE, related_name="poam")
    remediation = models.TextField()
    owner = models.CharField(max_length=200)
    target_date = models.DateField()
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)


class ScoreSnapshot(models.Model):
    class Reason(models.TextChoices):
        FINALIZED = "finalized", "Assessment Finalized"
        REFRESH = "refresh", "Annual / Material Change Refresh"
        CORRECTIVE = "corrective", "Corrective Action"

    assessment = models.ForeignKey(Assessment, on_delete=models.CASCADE, related_name="snapshots")
    score = models.IntegerField()
    reason = models.CharField(max_length=16, choices=Reason.choices)
    notes = models.TextField(blank=True)
    recorded_at = models.DateTimeField(auto_now_add=True)
    recorded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )

    class Meta:
        ordering = ["-recorded_at"]

class ObjectiveResult(models.Model):
    """One assessment objective within a control.

    A control like 3.5.3 (MFA) has sub-objectives [a], [b], [c]. Each is
    scored independently. The parent ControlResult's status is derived from
    these — see apps/assessments/derivation.py.

    objective_id is the NIST identifier, e.g. "3.5.3[a]".
    """

    class Result(models.TextChoices):
        NOT_ASSESSED = "not_assessed", "Not Assessed"
        SATISFIED = "satisfied", "Satisfied"
        OTHER_THAN_SATISFIED = "other_than_satisfied", "Other Than Satisfied"
        NOT_APPLICABLE = "na", "Not Applicable"

    control_result = models.ForeignKey(
        "ControlResult", on_delete=models.CASCADE, related_name="objective_results"
    )
    objective_id = models.CharField(max_length=32)   # e.g. "3.5.3[a]"
    result = models.CharField(
        max_length=20, choices=Result.choices, default=Result.NOT_ASSESSED
    )
    is_partial = models.BooleanField(
        default=False,
        help_text="Only meaningful for controls with a partial_rule. Indicates "
                  "the objective is partially met (e.g. encryption present but "
                  "not FIPS-validated).",
    )
    notes = models.TextField(blank=True)
    updated_at = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(
        "auth.User", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )

    class Meta:
        unique_together = [("control_result", "objective_id")]
        ordering = ["objective_id"]

    def __str__(self):
        return f"{self.objective_id}: {self.get_result_display()}"
