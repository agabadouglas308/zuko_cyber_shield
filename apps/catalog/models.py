from django.core.exceptions import ValidationError
from django.db import models


class Family(models.Model):
    code = models.CharField(max_length=4, unique=True)
    number = models.CharField(max_length=8)
    name = models.CharField(max_length=128)
    order = models.PositiveSmallIntegerField()

    class Meta:
        ordering = ["order"]
        verbose_name_plural = "families"

    def __str__(self):
        return f"{self.number} {self.name}"


class Control(models.Model):
    class Weight(models.IntegerChoices):
        LOW = 1, "1 point"
        MEDIUM = 3, "3 points"
        HIGH = 5, "5 points"

    class PartialRule(models.TextChoices):
        NONE = "", "None"
        MFA = "mfa", "MFA partial credit (3.5.3)"
        FIPS = "fips", "FIPS crypto partial credit (3.13.11)"

    control_id = models.CharField(max_length=16, unique=True)
    family = models.ForeignKey(Family, on_delete=models.PROTECT, related_name="controls")
    title = models.CharField(max_length=255)
    requirement = models.TextField()
    discussion = models.TextField(blank=True)

    sprs_weight = models.PositiveSmallIntegerField(choices=Weight.choices)
    partial_rule = models.CharField(
        max_length=8, choices=PartialRule.choices, blank=True, default=""
    )
    partial_deduction = models.PositiveSmallIntegerField(null=True, blank=True)

    cmmc_level_1 = models.BooleanField(default=False)
    objectives = models.JSONField(default=list, blank=True)
    order = models.PositiveSmallIntegerField(default=0)

    class Meta:
        ordering = ["family__order", "order"]

    def __str__(self):
        return f"{self.control_id} {self.title}"

    def clean(self):
        if self.partial_rule and self.partial_deduction is None:
            raise ValidationError(
                "Controls with a partial_rule must define partial_deduction."
            )
        if not self.partial_rule and self.partial_deduction is not None:
            raise ValidationError(
                "partial_deduction is only valid on controls with a partial_rule."
            )