from datetime import timedelta

from django import forms
from django.utils import timezone

from .models import ControlResult, Evidence, POAMEntry


class ControlResultForm(forms.ModelForm):
    remediation = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={
            "rows": 3,
            "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
            "placeholder": "What will you do to close this gap?",
        }),
    )
    owner = forms.CharField(
        required=False,
        widget=forms.TextInput(attrs={
            "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
            "placeholder": "Name or role responsible",
        }),
    )
    target_date = forms.DateField(
        required=False,
        widget=forms.DateInput(attrs={
            "type": "date",
            "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
        }),
    )

    class Meta:
        model = ControlResult
        fields = ["status", "narrative"]
        widgets = {
            "status": forms.Select(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
            }),
            "narrative": forms.Textarea(attrs={
                "rows": 6,
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm font-mono",
            }),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        control = self.instance.control if self.instance and self.instance.pk else None

        # 1. Partial only valid on controls with a partial_rule
        if control and not control.partial_rule:
            self.fields["status"].choices = [
                (v, l) for v, l in self.fields["status"].choices
                if v != ControlResult.Status.PARTIAL
            ]

        # 2. Pre-fill POA&M fields from an existing entry
        if self.instance and self.instance.pk:
            try:
                poam = self.instance.poam
                self.fields["remediation"].initial = poam.remediation
                self.fields["owner"].initial = poam.owner
                self.fields["target_date"].initial = poam.target_date
            except POAMEntry.DoesNotExist:
                pass

        # 3. Default target date = today + 90 days
        if not self.fields["target_date"].initial:
            self.fields["target_date"].initial = timezone.now().date() + timedelta(days=90)

    def clean(self):
        cleaned = super().clean()
        status = cleaned.get("status")
        control = self.instance.control if self.instance and self.instance.pk else None

        if (status == ControlResult.Status.PARTIAL
                and control and not control.partial_rule):
            raise forms.ValidationError(
                f"Control {control.control_id} does not support partial status. "
                f"Partial credit applies only to MFA (3.5.3) and FIPS cryptography (3.13.11)."
            )

        if status == ControlResult.Status.NOT_MET:
            if not cleaned.get("remediation"):
                self.add_error("remediation", "Required when status is Not Met.")
            if not cleaned.get("owner"):
                self.add_error("owner", "Required when status is Not Met.")
            if not cleaned.get("target_date"):
                self.add_error("target_date", "Required when status is Not Met.")
            elif cleaned["target_date"] < timezone.now().date():
                self.add_error("target_date", "Target date must be in the future.")

        return cleaned

    def save(self, commit=True):
        result = super().save(commit=commit)
        if not commit:
            return result

        if self.cleaned_data.get("status") == ControlResult.Status.NOT_MET:
            POAMEntry.objects.update_or_create(
                result=result,
                defaults={
                    "remediation": self.cleaned_data["remediation"],
                    "owner": self.cleaned_data["owner"],
                    "target_date": self.cleaned_data["target_date"],
                },
            )
        else:
            POAMEntry.objects.filter(result=result).delete()

        return result


ALLOWED_EVIDENCE_EXTENSIONS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    ".doc", ".docx", ".xls", ".xlsx", ".txt", ".csv",
}
MAX_EVIDENCE_SIZE = 10 * 1024 * 1024  # 10 MB


class EvidenceForm(forms.ModelForm):
    class Meta:
        model = Evidence
        fields = ["file", "caption"]
        widgets = {
            "file": forms.ClearableFileInput(attrs={
                "class": "mt-1 block w-full text-sm text-slate-700 file:mr-3 file:rounded file:border-0 file:bg-slate-900 file:px-3 file:py-2 file:text-sm file:font-medium file:text-white hover:file:bg-slate-700",
            }),
            "caption": forms.TextInput(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
                "placeholder": "e.g. Access Control Policy v2.1 (2026-03-15)",
            }),
        }

    def clean_file(self):
        f = self.cleaned_data["file"]
        if f.size > MAX_EVIDENCE_SIZE:
            raise forms.ValidationError(
                f"File too large ({f.size // (1024*1024)} MB). Maximum is 10 MB."
            )
        import os
        ext = os.path.splitext(f.name)[1].lower()
        if ext not in ALLOWED_EVIDENCE_EXTENSIONS:
            raise forms.ValidationError(
                f"File type '{ext}' not allowed. Allowed: "
                f"{', '.join(sorted(ALLOWED_EVIDENCE_EXTENSIONS))}"
            )
        return f
