"""Views for MSP-level operations: client list, client creation."""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.db.models import Count, Q
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.generic import ListView

from apps.assessments.models import Assessment, ScoreSnapshot
from apps.soc.models import SocAgent, SocAlert

from .forms import ClientOrganizationForm
from .models import AuditLog, Membership, Organization
from .permissions import can_admin, can_view, get_role


class MspRequiredMixin(LoginRequiredMixin):
    """Attach self.msp and require that the user is Admin of it."""

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return super().dispatch(request, *args, **kwargs)

        msp_slug = kwargs.get("msp_slug")
        msp = get_object_or_404(Organization, slug=msp_slug, is_msp=True)
        if not can_admin(request.user, msp):
            raise Http404()
        self.msp = msp
        return super().dispatch(request, *args, **kwargs)


class MspClientListView(MspRequiredMixin, ListView):
    """MSP overview: one row per client, with key metrics."""

    template_name = "orgs/msp_clients.html"
    context_object_name = "clients"

    def get_queryset(self):
        return Organization.objects.filter(managed_by=self.msp).order_by("name")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        clients = list(ctx["clients"])
        client_ids = [c.pk for c in clients]

        # Batch the per-client metrics into four aggregate queries instead of N.
        agent_counts = {
            row["organization_id"]: row
            for row in SocAgent.objects.filter(
                organization_id__in=client_ids
            ).values("organization_id").annotate(
                total=Count("id"),
                active=Count("id", filter=Q(status=SocAgent.Status.ACTIVE)),
                disconnected=Count("id", filter=Q(status=SocAgent.Status.DISCONNECTED)),
            )
        }

        alert_counts = {
            row["organization_id"]: row
            for row in SocAlert.objects.filter(
                organization_id__in=client_ids,
            ).values("organization_id").annotate(
                total=Count("id"),
                critical=Count("id", filter=Q(rule_level__gte=12)),
                high=Count("id", filter=Q(rule_level__gte=8, rule_level__lt=12)),
                new=Count("id", filter=Q(triage_status=SocAlert.TriageStatus.NEW)),
            )
        }

        # Latest score per client — most recent finalized assessment
        latest_scores = {}
        for snap in ScoreSnapshot.objects.filter(
            assessment__organization_id__in=client_ids
        ).select_related("assessment__organization").order_by(
            "assessment__organization_id", "-recorded_at"
        ):
            org_id = snap.assessment.organization_id
            if org_id not in latest_scores:
                latest_scores[org_id] = snap.score

        rows = []
        for client in clients:
            rows.append({
                "organization": client,
                "agents": agent_counts.get(client.pk, {}),
                "alerts": alert_counts.get(client.pk, {}),
                "score": latest_scores.get(client.pk),
            })

        ctx["rows"] = rows
        ctx["msp"] = self.msp
        return ctx


@login_required
def msp_client_create(request, msp_slug):
    msp = get_object_or_404(Organization, slug=msp_slug, is_msp=True)
    if not can_admin(request.user, msp):
        raise Http404()

    if request.method == "POST":
        form = ClientOrganizationForm(request.POST, msp=msp)
        if form.is_valid():
            client = form.save(commit=False)
            client.managed_by = msp
            client.is_msp = False
            client.save()

            # Give the creator an Admin membership on the client so they can
            # work in it directly without going through MSP permission resolution.
            Membership.objects.get_or_create(
                user=request.user, organization=client,
                defaults={"role": Membership.Role.ADMIN},
            )

            AuditLog.record(
                user=request.user, action=AuditLog.Action.CREATE, obj=client,
                changes={"name": client.name, "managed_by": msp.slug},
                request=request, organization=msp,
            )
            messages.success(request, f"Client '{client.name}' created.")
            return redirect("orgs:msp_clients", msp_slug=msp.slug)
    else:
        form = ClientOrganizationForm(msp=msp)

    return render(request, "orgs/msp_client_create.html", {
        "msp": msp,
        "form": form,
    })
