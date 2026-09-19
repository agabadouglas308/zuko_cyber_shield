from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST
from django.views.generic import ListView

from apps.orgs.models import Organization
from apps.orgs.permissions import can_edit, can_view

from .models import SocAlert


def _severity_filter(severity):
    """Map a severity label to the Wazuh rule_level range."""
    return {
        "critical": Q(rule_level__gte=12),
        "high": Q(rule_level__gte=8, rule_level__lt=12),
        "medium": Q(rule_level__gte=4, rule_level__lt=8),
        "low": Q(rule_level__lt=4),
    }.get(severity)


class AlertListView(LoginRequiredMixin, ListView):
    template_name = "soc/alerts.html"
    context_object_name = "alerts"
    paginate_by = 50

    def dispatch(self, request, *args, **kwargs):
        # Let LoginRequiredMixin redirect anonymous users to /login/ first
        if not request.user.is_authenticated:
            return super().dispatch(request, *args, **kwargs)

        self.organization = get_object_or_404(Organization, slug=kwargs["slug"])
        if not can_view(request.user, self.organization):
            raise Http404()
        return super().dispatch(request, *args, **kwargs)

    def get_queryset(self):
        qs = SocAlert.objects.filter(
            organization=self.organization
        ).select_related("agent")

        severity = self.request.GET.get("severity", "")
        sev_q = _severity_filter(severity)
        if sev_q is not None:
            qs = qs.filter(sev_q)

        status = self.request.GET.get("status", "")
        if status in dict(SocAlert.TriageStatus.choices):
            qs = qs.filter(triage_status=status)

        return qs

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["organization"] = self.organization
        ctx["current_severity"] = self.request.GET.get("severity", "")
        ctx["current_status"] = self.request.GET.get("status", "")
        ctx["can_edit"] = can_edit(self.request.user, self.organization)

        # Filters without the page param — used for pagination links
        params = self.request.GET.copy()
        params.pop("page", None)
        ctx["filter_qs"] = params.urlencode()

        # Counts per severity (unfiltered) for the sidebar
        counts = SocAlert.objects.filter(
            organization=self.organization
        ).aggregate(
            total=Count("id"),
            critical=Count("id", filter=Q(rule_level__gte=12)),
            high=Count("id", filter=Q(rule_level__gte=8, rule_level__lt=12)),
            medium=Count("id", filter=Q(rule_level__gte=4, rule_level__lt=8)),
            low=Count("id", filter=Q(rule_level__lt=4)),
            new=Count("id", filter=Q(triage_status=SocAlert.TriageStatus.NEW)),
            investigating=Count("id", filter=Q(triage_status=SocAlert.TriageStatus.INVESTIGATING)),
            resolved=Count("id", filter=Q(triage_status=SocAlert.TriageStatus.RESOLVED)),
            false_positive=Count("id", filter=Q(triage_status=SocAlert.TriageStatus.FALSE_POSITIVE)),
        )
        ctx["counts"] = counts
        return ctx


@login_required
def alert_detail(request, pk):
    alert = get_object_or_404(SocAlert, pk=pk)
    if not can_view(request.user, alert.organization):
        raise Http404()

    return render(request, "soc/alert_detail.html", {
        "alert": alert,
        "organization": alert.organization,
        "can_edit": can_edit(request.user, alert.organization),
    })


@login_required
@require_POST
def alert_triage(request, pk):
    alert = get_object_or_404(SocAlert, pk=pk)
    if not can_edit(request.user, alert.organization):
        raise Http404()

    new_status = request.POST.get("status", "")
    if new_status not in dict(SocAlert.TriageStatus.choices):
        messages.error(request, "Invalid triage status.")
        return redirect("soc:alert_detail", pk=pk)

    alert.triage_status = new_status
    alert.triage_notes = request.POST.get("notes", "").strip()
    alert.triaged_by = request.user
    alert.triaged_at = timezone.now()
    alert.save(update_fields=[
        "triage_status", "triage_notes", "triaged_by", "triaged_at",
    ])

    messages.success(
        request, f"Alert marked as {alert.get_triage_status_display()}."
    )
    return redirect("soc:alert_detail", pk=pk)
