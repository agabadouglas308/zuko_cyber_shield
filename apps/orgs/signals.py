from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from .models import AuditLog


@receiver(user_logged_in)
def log_login(sender, request, user, **kwargs):
    AuditLog.record(
        user=user,
        action=AuditLog.Action.LOGIN,
        obj=user,
        changes={"event": "login_success"},
        request=request,
    )


@receiver(user_logged_out)
def log_logout(sender, request, user, **kwargs):
    if user is None:
        return
    AuditLog.record(
        user=user,
        action=AuditLog.Action.LOGOUT,
        obj=user,
        changes={"event": "logout"},
        request=request,
    )


@receiver(user_login_failed)
def log_login_failed(sender, credentials, request, **kwargs):
    """Record failed attempts. user=None because authentication didn't succeed;
    the attempted username is stored in the object_repr field for forensics.
    """
    attempted = credentials.get("username", "") if credentials else ""
    AuditLog.objects.create(
        user=None,
        organization=None,
        action=AuditLog.Action.LOGIN,
        object_type="User",
        object_id="",
        object_repr=f"FAILED login attempt for '{attempted}'",
        changes={"event": "login_failed", "attempted_username": attempted},
        ip_address=_client_ip(request) if request else None,
        user_agent=(request.META.get("HTTP_USER_AGENT", "")[:1000] if request else ""),
    )


def _client_ip(request):
    if request is None:
        return None
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")
