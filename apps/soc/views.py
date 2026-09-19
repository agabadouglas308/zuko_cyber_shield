from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import render
from django.views.decorators.http import require_POST

from apps.orgs.models import Organization
from apps.orgs.permissions import can_view

from .models import SocAgent, SyncRun


@login_required
def soc_dashboard(request, slug):
    """Show the SOC overview for one organization."""
    org = Organization.objects.filter(slug=slug).first()
    if org is None or not can_view(request.user, org):
        raise Http404()

    agents = SocAgent.objects.filter(organization=org).order_by("name")

    counts = {
        "total": agents.count(),
        "active": agents.filter(status=SocAgent.Status.ACTIVE).count(),
        "disconnected": agents.filter(status=SocAgent.Status.DISCONNECTED).count(),
        "never_connected": agents.filter(status=SocAgent.Status.NEVER_CONNECTED).count(),
    }

    recent_syncs = SyncRun.objects.all()[:10]

    return render(request, "soc/dashboard.html", {
        "organization": org,
        "agents": agents,
        "counts": counts,
        "recent_syncs": recent_syncs,
    })


@login_required
@require_POST
def sync_now(request, slug):
    """Trigger a Wazuh sync for one organization. Admin-only."""
    from django.contrib import messages
    from django.shortcuts import redirect

    from apps.orgs.permissions import can_admin

    from .services.sync import sync_agents

    org = Organization.objects.filter(slug=slug).first()
    if org is None:
        raise Http404()
    if not can_admin(request.user, org):
        raise Http404()

    run = sync_agents(organization=org, triggered_by=request.user)

    if run.status == run.Status.SUCCESS:
        messages.success(
            request,
            f"Sync complete. {run.agents_seen} seen, "
            f"{run.agents_added} added, {run.agents_updated} updated."
        )
    else:
        messages.error(request, f"Sync failed: {run.error_message}")

    return redirect("soc:dashboard", slug=slug)
