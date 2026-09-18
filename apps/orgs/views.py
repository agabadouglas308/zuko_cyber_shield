from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.generic import ListView

from apps.assessments.models import Assessment
from .forms import InvitationForm
from .models import AuditLog, Invitation, Membership, Organization
from .permissions import can_admin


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
        return redirect("orgs:invite_created", slug=slug, token=invitation.token)

    for field, errs in form.errors.items():
        for e in errs:
            messages.error(request, f"{field}: {e}")
    return redirect("orgs:members", slug=slug)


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
