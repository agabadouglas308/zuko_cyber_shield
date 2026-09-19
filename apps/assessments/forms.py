from datetime import timedelta

from django import forms
from django.utils import timezone

from .models import ControlResult, Evidence, ObjectiveResult, POAMEntry


ALLOWED_EVIDENCE_EXTENSIONS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".gif",
    ".doc", ".docx", ".xls", ".xlsx", ".txt", ".csv",
}
MAX_EVIDENCE_SIZE = 10 * 1024 * 1024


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
        fields = ["narrative"]
        widgets = {
            "narrative": forms.Textarea(attrs={
                "rows": 6,
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm font-mono",
            }),
        }

    def __init__(self, *args, **kwargs):
        self._user = kwargs.pop("user", None)
        super().__init__(*args, **kwargs)

        if self.instance and self.instance.pk:
            try:
                poam = self.instance.poam
                self.fields["remediation"].initial = poam.remediation
                self.fields["owner"].initial = poam.owner
                self.fields["target_date"].initial = poam.target_date
            except POAMEntry.DoesNotExist:
                pass

        if not self.fields["target_date"].initial:
            self.fields["target_date"].initial = timezone.now().date() + timedelta(days=90)

        control = self.instance.control if self.instance and self.instance.pk else None
        if not control:
            return

        if control.objectives:
            self._add_objective_fields(control)
        else:
            self._add_status_fallback_field(control)

    def _add_status_fallback_field(self, control):
        choices = [
            (v, l) for v, l in ControlResult.Status.choices
            if v != ControlResult.Status.PARTIAL or control.partial_rule
        ]
        self.fields["status"] = forms.ChoiceField(
            choices=choices,
            initial=self.instance.status,
            widget=forms.Select(attrs={
                "class": "mt-1 w-full rounded border border-slate-300 px-3 py-2 text-sm",
            }),
        )

    def _add_objective_fields(self, control):
        existing = {o.objective_id: o for o in self.instance.objective_results.all()}
        self.objective_fields = []

        for obj in control.objectives:
            obj_id = obj["id"]
            key = obj_id.replace(".", "_").replace("[", "_").replace("]", "")
            field_name = f"obj__{key}"

            initial = existing.get(obj_id)
            current = initial.result if initial else ObjectiveResult.Result.NOT_ASSESSED

            self.fields[field_name] = forms.ChoiceField(
                choices=[
                    (ObjectiveResult.Result.SATISFIED, "Satisfied"),
                    (ObjectiveResult.Result.OTHER_THAN_SATISFIED, "Other Than Satisfied"),
                    (ObjectiveResult.Result.NOT_APPLICABLE, "Not Applicable"),
                    (ObjectiveResult.Result.NOT_ASSESSED, "Not Assessed"),
                ],
                initial=current,
                required=False,
                widget=forms.RadioSelect(attrs={
                    "class": "mt-1 flex flex-wrap gap-4 text-sm",
                }),
            )

            partial_field_name = None
            partial_field = None
            if control.partial_rule:
                partial_field_name = f"partial__{key}"
                self.fields[partial_field_name] = forms.BooleanField(
                    required=False,
                    initial=initial.is_partial if initial else False,
                    label="Partially met (partial credit applies)",
                    widget=forms.CheckboxInput(attrs={"class": "rounded border-slate-300"}),
                )
                partial_field = self[partial_field_name]

            self.objective_fields.append({
                "id": obj_id,
                "text": obj["text"],
                "field_name": field_name,
                "field": self[field_name],
                "partial_field_name": partial_field_name,
                "partial_field": partial_field,
            })

    def clean(self):
        cleaned = super().clean()
        control = self.instance.control if self.instance and self.instance.pk else None
        if not control:
            return cleaned

        if not control.objectives:
            status = cleaned.get("status")
            if status == ControlResult.Status.PARTIAL and not control.partial_rule:
                raise forms.ValidationError(
                    f"Control {control.control_id} does not support partial status."
                )

        needs_poam = False
        if control.objectives:
            for obj in control.objectives:
                key = obj["id"].replace(".", "_").replace("[", "_").replace("]", "")
                if cleaned.get(f"obj__{key}") == ObjectiveResult.Result.OTHER_THAN_SATISFIED:
                    needs_poam = True
                    break
        else:
            needs_poam = cleaned.get("status") == ControlResult.Status.NOT_MET

        if needs_poam:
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
        result = super().save(commit=False)

        if "status" in self.cleaned_data:
            result.status = self.cleaned_data["status"]

        if not commit:
            return result

        result.save()

        control = result.control
        if control.objectives:
            for obj in control.objectives:
                obj_id = obj["id"]
                key = obj_id.replace(".", "_").replace("[", "_").replace("]", "")
                value = self.cleaned_data.get(f"obj__{key}")
                if value is None:
                    continue

                is_partial = False
                if control.partial_rule:
                    is_partial = bool(self.cleaned_data.get(f"partial__{key}"))

                ObjectiveResult.objects.update_or_create(
                    control_result=result,
                    objective_id=obj_id,
                    defaults={
                        "result": value,
                        "is_partial": is_partial,
                        "updated_by": self._user,
                    },
                )

        result.refresh_from_db()
        if result.status == ControlResult.Status.NOT_MET:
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
