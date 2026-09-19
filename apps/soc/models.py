from django.conf import settings
from django.db import models


class SocAgent(models.Model):
    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        DISCONNECTED = "disconnected", "Disconnected"
        NEVER_CONNECTED = "never_connected", "Never Connected"
        PENDING = "pending", "Pending"

    agent_id = models.CharField(max_length=16, unique=True)
    name = models.CharField(max_length=255)
    ip = models.GenericIPAddressField(null=True, blank=True)
    os_name = models.CharField(max_length=64, blank=True)
    os_version = models.CharField(max_length=64, blank=True)
    version = models.CharField(max_length=32, blank=True)
    status = models.CharField(
        max_length=24, choices=Status.choices, default=Status.PENDING,
    )
    last_keepalive = models.DateTimeField(null=True, blank=True)
    wazuh_group = models.CharField(max_length=64, blank=True, db_index=True)
    organization = models.ForeignKey(
        "orgs.Organization", on_delete=models.CASCADE, related_name="soc_agents",
        null=True, blank=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]
        indexes = [models.Index(fields=["organization", "status"])]

    def __str__(self):
        return f"{self.agent_id} {self.name} ({self.status})"


class SyncRun(models.Model):
    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        SUCCESS = "success", "Success"
        FAILED = "failed", "Failed"

    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.RUNNING,
    )
    agents_seen = models.IntegerField(default=0)
    agents_added = models.IntegerField(default=0)
    agents_updated = models.IntegerField(default=0)
    error_message = models.TextField(blank=True)
    triggered_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="sync_runs",
    )

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"Sync {self.started_at:%Y-%m-%d %H:%M} [{self.status}]"
