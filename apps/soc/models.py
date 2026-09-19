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


class SocAlert(models.Model):
    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    class TriageStatus(models.TextChoices):
        NEW = "new", "New"
        INVESTIGATING = "investigating", "Investigating"
        RESOLVED = "resolved", "Resolved"
        FALSE_POSITIVE = "false_positive", "False Positive"

    fingerprint = models.CharField(max_length=64, unique=True, db_index=True)

    timestamp = models.DateTimeField(db_index=True)

    rule_id = models.CharField(max_length=32, db_index=True)
    rule_description = models.CharField(max_length=512)
    rule_level = models.PositiveSmallIntegerField(default=0)
    rule_groups = models.JSONField(default=list, blank=True)

    mitre_ids = models.JSONField(default=list, blank=True)
    mitre_tactics = models.JSONField(default=list, blank=True)
    mitre_techniques = models.JSONField(default=list, blank=True)

    wazuh_agent_id = models.CharField(max_length=16, db_index=True)
    agent_name = models.CharField(max_length=255, blank=True)
    agent = models.ForeignKey(
        SocAgent, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="alerts",
    )

    full_log = models.TextField(blank=True)

    organization = models.ForeignKey(
        "orgs.Organization", null=True, blank=True, on_delete=models.CASCADE,
        related_name="soc_alerts",
    )

    triage_status = models.CharField(
        max_length=20, choices=TriageStatus.choices,
        default=TriageStatus.NEW, db_index=True,
    )
    triage_notes = models.TextField(blank=True)
    triaged_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )
    triaged_at = models.DateTimeField(null=True, blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["organization", "-timestamp"]),
            models.Index(fields=["organization", "triage_status"]),
        ]

    def __str__(self):
        return f"{self.timestamp:%Y-%m-%d %H:%M} [{self.rule_level}] {self.rule_description[:60]}"

    @property
    def severity(self):
        if self.rule_level >= 12:
            return self.Severity.CRITICAL
        if self.rule_level >= 8:
            return self.Severity.HIGH
        if self.rule_level >= 4:
            return self.Severity.MEDIUM
        return self.Severity.LOW

    def get_severity_display(self):
        return {
            self.Severity.LOW: "Low",
            self.Severity.MEDIUM: "Medium",
            self.Severity.HIGH: "High",
            self.Severity.CRITICAL: "Critical",
        }[self.severity]
