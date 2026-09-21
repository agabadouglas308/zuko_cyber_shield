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
        "can_admin": can_admin(request.user, alert.organization),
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


# ---------------------------------------------------------------------------
# Response actions
# ---------------------------------------------------------------------------

from apps.orgs.permissions import can_admin
from apps.soc.models import ResponseAction
from apps.soc.services.response import execute_action


@login_required
@require_POST
def alert_respond(request, pk):
    """Trigger a response action from the alert detail page. Admin only."""
    alert = get_object_or_404(SocAlert, pk=pk)
    if not can_admin(request.user, alert.organization):
        raise Http404()

    action_type = request.POST.get("action_type", "")
    if action_type not in dict(ResponseAction.ActionType.choices):
        messages.error(request, "Invalid action type.")
        return redirect("soc:alert_detail", pk=pk)

    # Determine the target based on the action
    if action_type == ResponseAction.ActionType.BLOCK_IP:
        target = request.POST.get("target", "").strip()
        if not target:
            messages.error(request, "An IP address is required.")
            return redirect("soc:alert_detail", pk=pk)
    elif action_type == ResponseAction.ActionType.ISOLATE_HOST:
        target = alert.wazuh_agent_id
        if not target:
            messages.error(request, "This alert has no agent to isolate.")
            return redirect("soc:alert_detail", pk=pk)
    elif action_type == ResponseAction.ActionType.RESTART_AGENT:
        target = alert.wazuh_agent_id
    elif action_type == ResponseAction.ActionType.DISABLE_ACCOUNT:
        target = request.POST.get("target", "").strip()
        if not target:
            messages.error(request, "A username is required.")
            return redirect("soc:alert_detail", pk=pk)
    else:
        target = ""

    action = execute_action(
        organization=alert.organization,
        action_type=action_type,
        target=target,
        user=request.user,
        alert=alert,
        agent=alert.agent,
    )

    if action.status == ResponseAction.Status.SUCCESS:
        messages.success(
            request,
            f"{action.get_action_type_display()} succeeded on {target}.",
        )
    else:
        messages.error(
            request,
            f"{action.get_action_type_display()} failed: {action.error_message[:200]}",
        )

    return redirect("soc:alert_detail", pk=pk)


@login_required
def response_history(request, slug):
    """List all response actions for an organization."""
    org = get_object_or_404(Organization, slug=slug)
    if not can_view(request.user, org):
        raise Http404()

    actions = ResponseAction.objects.filter(
        organization=org
    ).select_related("alert", "agent", "requested_by").order_by("-requested_at")[:200]

    return render(request, "soc/response_history.html", {
        "organization": org,
        "actions": actions,
        "can_admin": can_admin(request.user, org),
    })
