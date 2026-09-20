import logging

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.mail import send_mail
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.urls import reverse
from django.views.generic import ListView

from apps.assessments.models import Assessment
from .forms import InvitationForm
from .models import AuditLog, Invitation, Membership, Organization
from .permissions import can_admin, can_edit, can_view


logger = logging.getLogger(__name__)


class OrgAdminRequiredMixin(LoginRequiredMixin):
    """Requires the user to be Admin of the org resolved from `slug` in the URL."""

    def get_organization(self):
        return get_object_or_404(Organization, slug=self.kwargs["slug"])

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return super().dispatch(request, *args, **kwargs)
        org = self.get_organization()
        if not can_admin(request.user, org):
            return HttpResponseForbidden("Only Admins can manage this organization.")
        return super().dispatch(request, *args, **kwargs)


class MembersView(OrgAdminRequiredMixin, ListView):
    template_name = "orgs/members.html"
    context_object_name = "members"

    def get_queryset(self):
        return Membership.objects.filter(
            organization=self.get_organization()
        ).select_related("user").order_by("created_at")

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx["organization"] = self.get_organization()
        ctx["invitations"] = Invitation.objects.filter(
            organization=self.get_organization()
        ).order_by("-created_at")[:20]
        ctx["invite_form"] = InvitationForm(organization=self.get_organization())
        return ctx


@login_required
def invite_create(request, slug):
    org = get_object_or_404(Organization, slug=slug)
    if not can_admin(request.user, org):
        return HttpResponseForbidden()

    if request.method != "POST":
        return redirect("orgs:members", slug=slug)

    form = InvitationForm(request.POST, organization=org)
    if form.is_valid():
        invitation = form.save(commit=False)
        invitation.organization = org
        invitation.invited_by = request.user
        invitation.save()

        AuditLog.record(
            user=request.user, action=AuditLog.Action.CREATE, obj=invitation,
            changes={"email": invitation.email, "role": invitation.role},
            request=request, organization=org,
        )

        # Send the invite email. If this fails (SMTP down, bad credentials,
        # or no provider configured), we still show the copy-link page as a
        # fallback so the admin can send the URL through another channel.
        accept_url = request.build_absolute_uri(
            reverse("orgs:invite_accept", kwargs={"token": invitation.token})
        )
        email_sent = _send_invite_email(invitation, request.user, accept_url)

        if email_sent:
            messages.success(request, f"Invitation email sent to {invitation.email}.")
        else:
            messages.warning(
                request,
                f"Email delivery failed. Copy the link below and send it to "
                f"{invitation.email} through another channel.",
            )

        return redirect("orgs:invite_created", slug=slug, token=invitation.token)

    for field, errs in form.errors.items():
        for e in errs:
            messages.error(request, f"{field}: {e}")
    return redirect("orgs:members", slug=slug)


def _send_invite_email(invitation, invited_by, accept_url):
    """Send the invitation email. Returns True on success, False on failure.

    Never raises — SMTP failures must not break invite creation.
    """
    try:
        subject = render_to_string(
            "orgs/invite_email_subject.txt",
            {"organization": invitation.organization},
        ).strip()
        body = render_to_string(
            "orgs/invite_email.txt",
            {
                "organization": invitation.organization,
                "invitation": invitation,
                "invited_by": invited_by,
                "accept_url": accept_url,
            },
        )
        send_mail(
            subject=subject,
            message=body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=[invitation.email],
            fail_silently=False,
        )
        return True
    except Exception as exc:
        logger.warning(
            "Invite email to %s failed: %s", invitation.email, exc,
        )
        return False


@login_required
def invite_created(request, slug, token):
    """Confirmation page showing the invite link to copy."""
    org = get_object_or_404(Organization, slug=slug)
    if not can_admin(request.user, org):
        return HttpResponseForbidden()
    invitation = get_object_or_404(Invitation, token=token, organization=org)
    accept_path = reverse("orgs:invite_accept", kwargs={"token": token})
    accept_url = request.build_absolute_uri(accept_path)
    return render(request, "orgs/invite_created.html", {
        "organization": org,
        "invitation": invitation,
        "accept_url": accept_url,
    })


@login_required
def invite_revoke(request, slug, token):
    org = get_object_or_404(Organization, slug=slug)
    if not can_admin(request.user, org):
        return HttpResponseForbidden()
    if request.method != "POST":
        return redirect("orgs:members", slug=slug)
    invitation = get_object_or_404(Invitation, token=token, organization=org)
    if invitation.is_accepted:
        messages.error(request, "Cannot revoke an already-accepted invitation.")
        return redirect("orgs:members", slug=slug)
    AuditLog.record(
        user=request.user, action=AuditLog.Action.DELETE, obj=invitation,
        changes={"email": invitation.email}, request=request, organization=org,
    )
    invitation.delete()
    messages.success(request, "Invitation revoked.")
    return redirect("orgs:members", slug=slug)


def invite_accept(request, token):
    """Public-ish accept page. Requires login; if the user's email matches the
    invitation, they join the org. Otherwise they can still accept (the org
    already gave permission) — but we log the mismatch.
    """
    invitation = get_object_or_404(Invitation, token=token)
    org = invitation.organization

    if not invitation.is_pending:
        return render(request, "orgs/invite_invalid.html", {
            "invitation": invitation,
            "reason": "This invitation has already been accepted." if invitation.is_accepted
                      else "This invitation has expired.",
        })

    if not request.user.is_authenticated:
        # Bounce to login, come back here after
        return redirect(f"/login/?next={request.path}")

    if request.method == "POST":
        try:
            membership = invitation.accept(request.user)
        except ValueError as e:
            messages.error(request, str(e))
            return redirect("assessments:list")

        AuditLog.record(
            user=request.user, action=AuditLog.Action.CREATE, obj=membership,
            changes={
                "joined_via_invite": invitation.pk,
                "role": membership.role,
                "email_matched": (request.user.email or "").lower() == invitation.email.lower(),
            },
            request=request, organization=org,
        )
        messages.success(request, f"Welcome to {org.name}.")
        return redirect("assessments:list")

    # GET — show the accept confirmation page
    already_member = Membership.objects.filter(
        user=request.user, organization=org
    ).exists()
    return render(request, "orgs/invite_accept.html", {
        "invitation": invitation,
        "organization": org,
        "already_member": already_member,
        "email_matches": (request.user.email or "").lower() == invitation.email.lower(),
    })


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

import json

from apps.assessments.models import Assessment, ScoreSnapshot
from django.db.models import Count


class DashboardView(LoginRequiredMixin):
    """Score-over-time chart for one organization.

    Uses Django's function-view style instead of a class to keep the
    aggregation logic readable.
    """


@login_required
def dashboard(request, slug):
    org = get_object_or_404(Organization, slug=slug)
    if not can_view(request.user, org):
        return HttpResponseForbidden("You don't have access to this organization.")

    # All snapshots across all assessments for this org, oldest first
    snapshots = ScoreSnapshot.objects.filter(
        assessment__organization=org
    ).select_related("assessment").order_by("recorded_at")

    series = [
        {
            "date": s.recorded_at.strftime("%Y-%m-%d %H:%M"),
            "score": s.score,
            "label": s.assessment.label,
            "assessment_id": s.assessment_id,
            "reason": s.get_reason_display(),
        }
        for s in snapshots
    ]

    # Current in-progress assessments (live score, not yet snapshotted)
    live = []
    for a in Assessment.objects.filter(organization=org).exclude(status="finalized"):
        live.append({
            "label": a.label,
            "assessment_id": a.pk,
            "score": a.score(),
            "status": a.get_status_display(),
        })

    # Drift count: active drifts across the latest assessment for this org
    from apps.soc.models import ControlDrift
    drift_count = ControlDrift.objects.filter(
        organization=org, state=ControlDrift.State.ACTIVE,
    ).count()

    stats = {
        "total_assessments": Assessment.objects.filter(organization=org).count(),
        "finalized": Assessment.objects.filter(organization=org, status="finalized").count(),
        "snapshot_count": len(series),
        "drift_count": drift_count,
    }
    if series:
        stats["latest_score"] = series[-1]["score"]
        stats["first_score"] = series[0]["score"]
        stats["delta"] = series[-1]["score"] - series[0]["score"]
    else:
        stats["latest_score"] = None
        stats["first_score"] = None
        stats["delta"] = 0

    return render(request, "orgs/dashboard.html", {
        "organization": org,
        "series": series,
        "series_json": json.dumps(series),
        "live": live,
        "stats": stats,
        "user_can_edit": can_edit(request.user, org),
    })
