from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import render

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
