"""Role-based permission helpers.

Roles, highest to lowest:
    Admin    — full control. Can finalize, invite, delete.
    Assessor — can edit assessments, control results, evidence.
    Viewer   — read-only.
"""

from .models import Membership

EDIT_ROLES = {Membership.Role.ADMIN, Membership.Role.ASSESSOR}
ADMIN_ROLES = {Membership.Role.ADMIN}


def get_role(user, organization):
    if not user or not user.is_authenticated or organization is None:
        return None
    m = Membership.objects.filter(user=user, organization=organization).first()
    return m.role if m else None


def can_view(user, organization):
    return get_role(user, organization) is not None


def can_edit(user, organization):
    return get_role(user, organization) in EDIT_ROLES


def can_admin(user, organization):
    return get_role(user, organization) in ADMIN_ROLES
