"""Role-based permission helpers with MSP hierarchy support.

Roles, highest to lowest:
    Admin    — full control. Can finalize, invite, delete.
    Assessor — can edit assessments, control results, evidence.
    Viewer   — read-only.

MSP hierarchy:
    A user who is Admin of an MSP is Admin of every client org that MSP manages.
    A user who is Assessor of an MSP is Assessor of every client org.
    A user who is Viewer of an MSP is Viewer of every client org.
    If a user has both a direct membership and an MSP membership, the higher
    role wins.
"""

from .models import Membership


EDIT_ROLES = {Membership.Role.ADMIN, Membership.Role.ASSESSOR}
ADMIN_ROLES = {Membership.Role.ADMIN}

_ROLE_RANK = {
    Membership.Role.ADMIN: 3,
    Membership.Role.ASSESSOR: 2,
    Membership.Role.VIEWER: 1,
}


def get_role(user, organization):
    """Return the user's effective role for an organization, considering MSP.

    Returns None if the user has no access.
    """
    if not user or not user.is_authenticated or organization is None:
        return None

    # Direct membership on this org
    direct = Membership.objects.filter(
        user=user, organization=organization
    ).values_list("role", flat=True).first()

    # If this is a client org, check the MSP
    msp_role = None
    msp = organization.managed_by
    if msp is not None:
        msp_role = Membership.objects.filter(
            user=user, organization=msp
        ).values_list("role", flat=True).first()

    candidates = [r for r in (direct, msp_role) if r is not None]
    if not candidates:
        return None

    return max(candidates, key=lambda r: _ROLE_RANK.get(r, 0))


def can_view(user, organization):
    return get_role(user, organization) is not None


def can_edit(user, organization):
    return get_role(user, organization) in EDIT_ROLES


def can_admin(user, organization):
    return get_role(user, organization) in ADMIN_ROLES


def visible_organizations(user):
    """Every organization the user can see.

    Includes: direct memberships, plus all clients of any MSP the user is in.
    Returns a queryset ordered by name.
    """
    from django.db.models import Q

    if not user or not user.is_authenticated:
        return Organization.objects.none()

    direct_ids = Membership.objects.filter(
        user=user
    ).values_list("organization_id", flat=True)

    msp_ids = Membership.objects.filter(
        user=user, organization__is_msp=True
    ).values_list("organization_id", flat=True)

    return Organization.objects.filter(
        Q(id__in=direct_ids) | Q(managed_by_id__in=msp_ids)
    ).distinct().order_by("name")


# Import at bottom to avoid circular dependency
from .models import Organization  # noqa: E402
