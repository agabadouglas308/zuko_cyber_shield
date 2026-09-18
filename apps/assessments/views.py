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
        ctx["evidence_form"] = EvidenceForm()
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


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

from django.http import FileResponse, Http404
from django.views.decorators.http import require_POST

from .forms import EvidenceForm
from .models import Evidence


def _user_can_see_org(user, organization):
    return Membership.objects.filter(user=user, organization=organization).exists()


@login_required
@require_POST
def evidence_upload(request, pk):
    """Attach a file to a ControlResult. Only org members may upload."""
    result = get_object_or_404(ControlResult, pk=pk)
    if not _user_can_see_org(request.user, result.assessment.organization):
        return HttpResponseForbidden()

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
    if not _user_can_see_org(request.user, result.assessment.organization):
        return HttpResponseForbidden()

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
    """Serve evidence through Django after an auth check.

    Never expose the raw MEDIA_URL path — anyone with the URL could fetch
    someone else's evidence without this view in front of it.
    """
    evidence = get_object_or_404(Evidence, pk=pk)
    if not _user_can_see_org(request.user, evidence.result.assessment.organization):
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
