from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import FileResponse, Http404, HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views.generic import CreateView, DetailView, ListView, UpdateView

from apps.catalog.models import Control, Family
from apps.orgs.models import AuditLog, Membership, Organization
from apps.orgs.permissions import can_admin, can_edit, can_view, get_role

from .forms import ControlResultForm, EvidenceForm
from .models import Assessment, ControlResult, Evidence
from .scoring import prioritized_gaps


# ---------------------------------------------------------------------------
# Mixins
# ---------------------------------------------------------------------------

class OrgScopedMixin(LoginRequiredMixin):
    def get_user_orgs(self):
        return Organization.objects.filter(
            memberships__user=self.request.user
        ).distinct()

    def get_queryset(self):
        return Assessment.objects.filter(organization__in=self.get_user_orgs())


class AssessmentPermissionMixin(OrgScopedMixin):
    """Attaches role-based permission flags to the context."""

    def get_permissions(self, assessment):
        return {
            "user_role": get_role(self.request.user, assessment.organization),
            "user_can_edit": can_edit(self.request.user, assessment.organization),
            "user_can_admin": can_admin(self.request.user, assessment.organization),
        }


# ---------------------------------------------------------------------------
# Views
# ---------------------------------------------------------------------------

class AssessmentListView(OrgScopedMixin, ListView):
    template_name = "assessments/list.html"
    context_object_name = "assessments"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        orgs = list(self.get_user_orgs())
        ctx["orgs"] = orgs
        # True if the user can create an assessment in at least one org
        ctx["can_create"] = any(can_edit(self.request.user, o) for o in orgs)
        return ctx


class AssessmentCreateView(OrgScopedMixin, CreateView):
    model = Assessment
    fields = ["label", "organization", "carried_forward_from"]
    template_name = "assessments/create.html"

    def get_form(self, form_class=None):
        form = super().get_form(form_class)
        # Only orgs the user can edit in
        editable_orgs = [
            o for o in self.get_user_orgs()
            if can_edit(self.request.user, o)
        ]
        form.fields["organization"].queryset = Organization.objects.filter(
            pk__in=[o.pk for o in editable_orgs]
        )
        form.fields["carried_forward_from"].queryset = self.get_queryset()
        form.fields["carried_forward_from"].required = False
        return form

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return super().dispatch(request, *args, **kwargs)
        # Must be Assessor+ in at least one org
        if not any(can_edit(request.user, o) for o in self.get_user_orgs()):
            return HttpResponseForbidden("You do not have permission to create assessments.")
        return super().dispatch(request, *args, **kwargs)

    def form_valid(self, form):
        assessment = form.instance
        assessment.created_by = self.request.user
        # Safety: the user must have edit permission on the chosen org
        if not can_edit(self.request.user, assessment.organization):
            return HttpResponseForbidden("You cannot create assessments for this organization.")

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


class AssessmentDetailView(AssessmentPermissionMixin, DetailView):
    template_name = "assessments/detail.html"
    context_object_name = "assessment"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        a = self.object
        results = list(a.results.select_related("control", "control__family"))
        ctx["score"] = a.score()
        ctx.update(self.get_permissions(a))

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
        self.object = self.get_object()
        # must be a member AND have edit rights
        if not can_edit(request.user, self.object.assessment.organization):
            return HttpResponseForbidden("You do not have permission to edit this control.")

        self._audit_old = {
            "status": self.object.status,
            "narrative": self.object.narrative,
        }
        return super().dispatch(request, *args, **kwargs)

    def get_form_kwargs(self):
        kwargs = super().get_form_kwargs()
        kwargs["user"] = self.request.user
        return kwargs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["assessment"] = self.object.assessment
        ctx["evidence_form"] = EvidenceForm()

        # Drift detected against this control, if any
        from apps.soc.models import ControlDrift
        ctx["drifts"] = ControlDrift.objects.filter(
            control_result=self.object,
            state=ControlDrift.State.ACTIVE,
        ).select_related("agent").order_by("wazuh_agent_id")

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
    # Non-members get 404 (don't reveal that the assessment exists).
    # Members who aren't Admins get 403 (they can see it but not finalize).
    assessment = get_object_or_404(
        Assessment, pk=pk, organization__memberships__user=request.user,
    )
    if not can_admin(request.user, assessment.organization):
        return HttpResponseForbidden("Only Admins can finalize an assessment.")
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


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@login_required
@require_POST
def evidence_upload(request, pk):
    result = get_object_or_404(ControlResult, pk=pk)
    if not can_edit(request.user, result.assessment.organization):
        return HttpResponseForbidden("You do not have permission to add evidence.")

    form = EvidenceForm(request.POST, request.FILES)
    if form.is_valid():
        evidence = form.save(commit=False)
        evidence.result = result
        evidence.uploaded_by = request.user
        evidence.save()

        AuditLog.record(
            user=request.user, action=AuditLog.Action.CREATE, obj=evidence,
            changes={"file": evidence.file.name, "caption": evidence.caption},
            request=request, organization=result.assessment.organization,
        )
        messages.success(request, f"Attached '{evidence.file.name}'.")
    else:
        for field, errs in form.errors.items():
            for e in errs:
                messages.error(request, f"{field}: {e}")

    return redirect("assessments:result_edit", pk=result.pk)


@login_required
@require_POST
def evidence_delete(request, pk):
    evidence = get_object_or_404(Evidence, pk=pk)
    result = evidence.result
    if not can_edit(request.user, result.assessment.organization):
        return HttpResponseForbidden("You do not have permission to delete evidence.")

    AuditLog.record(
        user=request.user, action=AuditLog.Action.DELETE, obj=evidence,
        changes={"file": evidence.file.name, "caption": evidence.caption},
        request=request, organization=result.assessment.organization,
    )
    evidence.file.delete(save=False)
    evidence.delete()
    messages.success(request, "Evidence removed.")
    return redirect("assessments:result_edit", pk=result.pk)


@login_required
def evidence_serve(request, pk):
    evidence = get_object_or_404(Evidence, pk=pk)
    if not can_view(request.user, evidence.result.assessment.organization):
        raise Http404()

    try:
        fh = evidence.file.open("rb")
    except FileNotFoundError:
        raise Http404("File no longer available.")

    import mimetypes
    content_type, _ = mimetypes.guess_type(evidence.file.name)
    response = FileResponse(fh, content_type=content_type or "application/octet-stream")
    response["Content-Disposition"] = f'inline; filename="{evidence.file.name.split("/")[-1]}"'
    return response


# ---------------------------------------------------------------------------
# AI drafting
# ---------------------------------------------------------------------------

import json
import logging

logger = logging.getLogger(__name__)


@login_required
@require_POST
def draft_narrative_view(request, pk):
    """Return a JSON draft narrative for a control. Never writes to the DB."""
    from .ai import DraftError, draft_narrative

    result = get_object_or_404(ControlResult, pk=pk)
    if not can_edit(request.user, result.assessment.organization):
        return JsonResponse({"error": "You do not have permission to draft for this control."}, status=403)

    try:
        payload = json.loads(request.body or "{}")
    except json.JSONDecodeError:
        return JsonResponse({"error": "Invalid request body."}, status=400)

    description = payload.get("description", "")

    try:
        draft = draft_narrative(result.control, description)
    except DraftError as e:
        return JsonResponse({"error": str(e)}, status=400)

    # Log the fact that AI drafting was used, but not the content of the draft.
    # The narrative only enters the audit log when the user saves it.
    AuditLog.record(
        user=request.user,
        action=AuditLog.Action.UPDATE,
        obj=result,
        changes={"ai_draft": "requested", "description_length": len(description)},
        request=request,
    )

    return JsonResponse({"draft": draft})
