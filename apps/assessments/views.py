from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.views.generic import CreateView, DetailView, ListView, UpdateView

from apps.catalog.models import Control, Family
from apps.orgs.models import AuditLog, Membership, Organization

from .forms import ControlResultForm
from .models import Assessment, ControlResult
from .scoring import prioritized_gaps


class OrgScopedMixin(LoginRequiredMixin):
    def get_user_orgs(self):
        return Organization.objects.filter(
            memberships__user=self.request.user
        ).distinct()

    def get_queryset(self):
        return Assessment.objects.filter(organization__in=self.get_user_orgs())


class AssessmentListView(OrgScopedMixin, ListView):
    template_name = "assessments/list.html"
    context_object_name = "assessments"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["orgs"] = self.get_user_orgs()
        return ctx


class AssessmentCreateView(OrgScopedMixin, CreateView):
    model = Assessment
    fields = ["label", "organization", "carried_forward_from"]
    template_name = "assessments/create.html"

    def get_form(self, form_class=None):
        form = super().get_form(form_class)
        form.fields["organization"].queryset = self.get_user_orgs()
        form.fields["carried_forward_from"].queryset = self.get_queryset()
        form.fields["carried_forward_from"].required = False
        return form

    def form_valid(self, form):
        assessment = form.instance
        assessment.created_by = self.request.user
        parent = form.cleaned_data.get("carried_forward_from")
        saved = super().form_valid(form)

        if parent:
            ControlResult.objects.bulk_create([
                ControlResult(
                    assessment=assessment,
                    control=r.control,
                    status=r.status,
                    narrative=r.narrative,
                )
                for r in parent.results.select_related("control")
            ])
            messages.success(self.request, f"Carried forward from '{parent.label}'.")
        else:
            ControlResult.objects.bulk_create([
                ControlResult(assessment=assessment, control=c)
                for c in Control.objects.all()
            ])

        AuditLog.record(
            user=self.request.user, action=AuditLog.Action.CREATE, obj=assessment,
            changes={"label": assessment.label, "carried_from": parent.pk if parent else None},
            request=self.request,
        )
        return saved

    def get_success_url(self):
        return reverse("assessments:detail", kwargs={"pk": self.object.pk})


class AssessmentDetailView(OrgScopedMixin, DetailView):
    template_name = "assessments/detail.html"
    context_object_name = "assessment"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        a = self.object
        results = list(a.results.select_related("control", "control__family"))
        ctx["score"] = a.score()

        counts = {status: 0 for status, _ in ControlResult.Status.choices}
        for r in results:
            counts[r.status] += 1
        ctx["counts"] = counts
        ctx["assessed"] = sum(v for k, v in counts.items() if k != ControlResult.Status.NOT_ASSESSED)
        ctx["total"] = len(results)

        by_family = {}
        for r in results:
            by_family.setdefault(r.control.family, []).append(r)
        families = Family.objects.filter(id__in=[f.id for f in by_family]).order_by("order")
        ctx["grouped"] = [(f, by_family[f]) for f in families]
        ctx["top_gaps"] = prioritized_gaps(results)[:8]
        return ctx


class ControlResultUpdateView(LoginRequiredMixin, UpdateView):
    model = ControlResult
    form_class = ControlResultForm
    template_name = "assessments/result_edit.html"

    def dispatch(self, request, *args, **kwargs):
        """Load the object and snapshot its current state BEFORE the form
        mutates it in-place. Without this, self.object is already updated
        by the time form_valid runs, and we cannot compute a diff.
        """
        self.object = self.get_object()

        orgs = Membership.objects.filter(
            user=request.user
        ).values_list("organization_id", flat=True)
        if self.object.assessment.organization_id not in orgs:
            return HttpResponseForbidden()

        # Snapshot for audit diff
        self._audit_old = {
            "status": self.object.status,
            "narrative": self.object.narrative,
        }

        return super().dispatch(request, *args, **kwargs)

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["assessment"] = self.object.assessment
        return ctx

    def form_valid(self, form):
        form.instance.updated_by = self.request.user
        response = super().form_valid(form)

        old = self._audit_old
        changes = {}
        if old["status"] != self.object.status:
            changes["status"] = {"from": old["status"], "to": self.object.status}
        if old["narrative"] != self.object.narrative:
            changes["narrative"] = {
                "from_length": len(old["narrative"] or ""),
                "to_length": len(self.object.narrative or ""),
            }

        if changes:
            AuditLog.record(
                user=self.request.user, action=AuditLog.Action.UPDATE, obj=self.object,
                changes=changes, request=self.request,
            )
        messages.success(self.request, f"Saved {self.object.control.control_id}.")
        return response

    def get_success_url(self):
        return reverse("assessments:detail", kwargs={"pk": self.object.assessment_id})


@login_required
def assessment_finalize(request, pk):
    assessment = get_object_or_404(
        Assessment, pk=pk, organization__memberships__user=request.user,
    )
    if request.method != "POST":
        return redirect("assessments:detail", pk=pk)
    try:
        snapshot = assessment.finalize(request.user)
        AuditLog.record(
            user=request.user, action=AuditLog.Action.FINALIZE, obj=assessment,
            changes={"score": snapshot.score}, request=request,
        )
        messages.success(request, f"Assessment finalized. Score recorded: {snapshot.score}")
    except ValueError as e:
        messages.error(request, str(e))
    return redirect("assessments:detail", pk=pk)
