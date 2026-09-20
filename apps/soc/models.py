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
    notified_at = models.DateTimeField(null=True, blank=True, db_index=True)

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


class ResponseAction(models.Model):
    """A response action taken against a Wazuh agent, IP, or account.

    Created before the Wazuh call and updated after. Every row is an
    immutable record of what was attempted, by whom, and what happened.
    """

    class ActionType(models.TextChoices):
        ISOLATE_HOST = "isolate_host", "Isolate host"
        BLOCK_IP = "block_ip", "Block IP"
        DISABLE_ACCOUNT = "disable_account", "Disable account"
        RESTART_AGENT = "restart_agent", "Restart agent"

    class Status(models.TextChoices):
        PENDING = "pending", "Pending"
        SUCCESS = "success", "Success"
        FAILED = "failed", "Failed"

    organization = models.ForeignKey(
        "orgs.Organization", on_delete=models.CASCADE,
        related_name="response_actions",
    )
    alert = models.ForeignKey(
        SocAlert, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="response_actions",
    )
    agent = models.ForeignKey(
        SocAgent, null=True, blank=True, on_delete=models.SET_NULL,
        related_name="response_actions",
    )

    action_type = models.CharField(max_length=32, choices=ActionType.choices)
    target = models.CharField(max_length=255)  # IP, username, or agent id
    parameters = models.JSONField(default=dict, blank=True)

    status = models.CharField(
        max_length=16, choices=Status.choices, default=Status.PENDING,
    )
    wazuh_response = models.TextField(blank=True)
    error_message = models.TextField(blank=True)

    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+",
    )
    requested_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-requested_at"]
        indexes = [
            models.Index(fields=["organization", "-requested_at"]),
            models.Index(fields=["organization", "status"]),
        ]

    def __str__(self):
        return f"{self.get_action_type_display()} → {self.target} [{self.status}]"


class ControlDrift(models.Model):
    """A live finding: a control marked 'Met' is failing on real endpoints.

    Produced by comparing Wazuh SCA findings to the assessor's recorded
    position. Does NOT overwrite the ControlResult. Drift is a parallel
    signal. When the failing check clears, the drift is marked resolved.
    """

    class State(models.TextChoices):
        ACTIVE = "active", "Active"
        ACKNOWLEDGED = "acknowledged", "Acknowledged"
        RESOLVED = "resolved", "Resolved"

    organization = models.ForeignKey(
        "orgs.Organization", on_delete=models.CASCADE,
        related_name="control_drifts",
    )
    control = models.ForeignKey(
        "catalog.Control", on_delete=models.CASCADE,
        related_name="drifts",
    )
    control_result = models.ForeignKey(
        "assessments.ControlResult", null=True, blank=True,
        on_delete=models.SET_NULL, related_name="drifts",
    )
    agent = models.ForeignKey(
        SocAgent, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="drifts",
    )
    wazuh_agent_id = models.CharField(max_length=16, db_index=True)

    # Snapshot of what the assessor said when drift was first detected.
    # Kept for the audit trail even if the ControlResult later changes.
    recorded_status = models.CharField(max_length=16)

    # The Wazuh SCA check that's failing
    sca_policy_id = models.CharField(max_length=64)
    sca_check_id = models.CharField(max_length=32)
    sca_check_title = models.CharField(max_length=512)
    sca_check_rationale = models.TextField(blank=True)
    sca_check_remediation = models.TextField(blank=True)

    # Lifecycle
    state = models.CharField(
        max_length=16, choices=State.choices,
        default=State.ACTIVE, db_index=True,
    )
    first_detected_at = models.DateTimeField(auto_now_add=True)
    last_seen_at = models.DateTimeField(auto_now=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    acknowledged_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, blank=True,
        on_delete=models.SET_NULL, related_name="+",
    )
    acknowledged_at = models.DateTimeField(null=True, blank=True)
    notified_at = models.DateTimeField(null=True, blank=True, db_index=True)

    class Meta:
        ordering = ["-last_seen_at"]
        unique_together = [("control", "wazuh_agent_id", "sca_check_id")]
        indexes = [
            models.Index(fields=["organization", "state"]),
            models.Index(fields=["control_result", "state"]),
        ]

    def __str__(self):
        return f"{self.control.control_id} drift on {self.wazuh_agent_id} [{self.state}]"
