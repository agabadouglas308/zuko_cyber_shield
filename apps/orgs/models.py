from django.conf import settings
from django.db import models


class Organization(models.Model):
    name = models.CharField(max_length=200)
    slug = models.SlugField(unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    # -- MSP hierarchy ----------------------------------------------------
    is_msp = models.BooleanField(
        default=False,
        help_text="True if this organization manages other client organizations.",
    )
    managed_by = models.ForeignKey(
        "self", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="clients",
        help_text="If set, this organization is a client managed by the referenced MSP.",
    )
    wazuh_group = models.CharField(
        max_length=64, blank=True, db_index=True,
        help_text="Wazuh agent group name for this organization. Routes agents and alerts.",
    )

    # Notification preferences
    notify_critical_alerts = models.BooleanField(
        default=True,
        help_text="Send email when a critical or high-severity alert is ingested.",
    )
    notify_drift = models.BooleanField(
        default=True,
        help_text="Send email when new control drift is detected.",
    )
    notification_emails = models.TextField(
        blank=True,
        help_text="One email per line. Leave blank to use all Admins of this org.",
    )

    def get_notification_recipients(self):
        """Return the list of email addresses to notify.

        If notification_emails is set, use those. Otherwise, fall back to the
        emails of every Admin of this organization.
        """
        if self.notification_emails.strip():
            return [
                line.strip()
                for line in self.notification_emails.splitlines()
                if line.strip()
            ]
        return list(
            Membership.objects.filter(
                organization=self, role=Membership.Role.ADMIN,
            ).exclude(
                user__email="",
            ).values_list("user__email", flat=True).distinct()
        )

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name

    @property
    def is_client(self):
        return self.managed_by is not None

    def get_msp(self):
        """Return the MSP that manages this org, or self if it is the MSP."""
        return self.managed_by if self.managed_by else self

    def all_client_orgs(self):
        """If this is an MSP, return all its clients. Otherwise empty."""
        if self.is_msp:
            return Organization.objects.filter(managed_by=self)
        return Organization.objects.none()


class Membership(models.Model):
    class Role(models.TextChoices):
        ADMIN = "admin", "Admin"
        ASSESSOR = "assessor", "Assessor"
        VIEWER = "viewer", "Viewer"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="memberships"
    )
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="memberships"
    )
    role = models.CharField(max_length=16, choices=Role.choices, default=Role.VIEWER)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("user", "organization")]

    def __str__(self):
        return f"{self.user} @ {self.organization} ({self.role})"


class AuditLogQuerySet(models.QuerySet):
    def update(self, *args, **kwargs):
        raise NotImplementedError("Audit log entries are immutable.")

    def delete(self, *args, **kwargs):
        raise NotImplementedError("Audit log entries are immutable.")


class AuditLog(models.Model):
    """Append-only record of consequential actions.

    Every write to an Assessment, ControlResult, POA&M, or score snapshot
    should produce one entry. This is what makes the tool defensible when
    a customer or auditor asks "who changed this, when, and why?"

    Rows are never updated or deleted. Enforced in the model layer via
    AuditLogQuerySet and AuditLog.delete().
    """

    class Action(models.TextChoices):
        CREATE = "create", "Create"
        UPDATE = "update", "Update"
        DELETE = "delete", "Delete"
        FINALIZE = "finalize", "Finalize"
        LOGIN = "login", "Login"
        LOGOUT = "logout", "Logout"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="audit_entries",
    )
    organization = models.ForeignKey(
        Organization, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="audit_entries",
    )
    action = models.CharField(max_length=16, choices=Action.choices)
    object_type = models.CharField(max_length=64)
    object_id = models.CharField(max_length=64)
    object_repr = models.CharField(max_length=255, blank=True)
    changes = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True)
    recorded_at = models.DateTimeField(auto_now_add=True, db_index=True)

    objects = AuditLogQuerySet.as_manager()

    class Meta:
        ordering = ["-recorded_at"]
        indexes = [
            models.Index(fields=["object_type", "object_id"]),
            models.Index(fields=["organization", "-recorded_at"]),
        ]

    def __str__(self):
        return f"{self.recorded_at:%Y-%m-%d %H:%M} {self.user} {self.action} {self.object_type}#{self.object_id}"

    def delete(self, *args, **kwargs):
        raise NotImplementedError("Audit log entries are immutable.")

    @classmethod
    def record(cls, *, user, action, obj, changes=None, request=None, organization=None):
        """Write one audit entry. Call this from any view that mutates state."""
        ip = None
        ua = ""
        if request is not None:
            ip = _client_ip(request)
            ua = request.META.get("HTTP_USER_AGENT", "")[:1000]

        if organization is None:
            organization = getattr(obj, "organization", None)
            if organization is None and hasattr(obj, "assessment"):
                organization = obj.assessment.organization

        return cls.objects.create(
            user=user if (user and user.is_authenticated) else None,
            organization=organization,
            action=action,
            object_type=obj.__class__.__name__,
            object_id=str(obj.pk),
            object_repr=str(obj)[:255],
            changes=changes or {},
            ip_address=ip,
            user_agent=ua,
        )


def _client_ip(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


import secrets
from datetime import timedelta

from django.utils import timezone


def _generate_token():
    return secrets.token_urlsafe(32)


class Invitation(models.Model):
    """Pending invite to join an organization with a specific role.

    Lifecycle:
        created  →  pending  (token valid, expires_at in the future)
                 →  accepted (accepted_at set, Membership created)
                 →  expired  (past expires_at)
    """

    EXPIRY_DAYS = 7

    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE, related_name="invitations"
    )
    email = models.EmailField()
    role = models.CharField(max_length=16, choices=Membership.Role.choices)
    token = models.CharField(max_length=64, unique=True, default=_generate_token)
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    accepted_at = models.DateTimeField(null=True, blank=True)
    accepted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"Invite {self.email} → {self.organization.slug} ({self.role})"

    def save(self, *args, **kwargs):
        if not self.expires_at:
            self.expires_at = timezone.now() + timedelta(days=self.EXPIRY_DAYS)
        super().save(*args, **kwargs)

    @property
    def is_expired(self):
        return timezone.now() > self.expires_at

    @property
    def is_accepted(self):
        return self.accepted_at is not None

    @property
    def is_pending(self):
        return not self.is_accepted and not self.is_expired

    def accept(self, user):
        """Create a Membership for the user and mark this invitation accepted."""
        if not self.is_pending:
            raise ValueError("Invitation is not pending.")
        membership, _ = Membership.objects.get_or_create(
            user=user, organization=self.organization,
            defaults={"role": self.role},
        )
        self.accepted_at = timezone.now()
        self.accepted_by = user
        self.save(update_fields=["accepted_at", "accepted_by"])
        return membership
