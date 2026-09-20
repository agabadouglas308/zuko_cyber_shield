"""Email notifications for critical alerts and new drift.

Design:
- Notifications are batched per organization. One email per org per run.
- Only alerts above a severity threshold are emailed. The rest stay in
  the dashboard.
- Once notified, the alert or drift is marked with notified_at, so
  re-running the command doesn't send duplicates.
"""

import logging

from django.conf import settings
from django.core.mail import send_mail
from django.template.loader import render_to_string
from django.utils import timezone

from apps.soc.models import ControlDrift, SocAlert

logger = logging.getLogger(__name__)

# Rule level threshold: 8+ is High, 12+ is Critical. We notify on 8 and up.
CRITICAL_THRESHOLD = 8

# Cap the number of items listed in a single email
MAX_ITEMS_PER_EMAIL = 25


def notify_organization(organization):
    """Send notification emails for one organization. Returns a dict of counts."""
    if not organization.get_notification_recipients():
        return {"alerts": 0, "drifts": 0, "emails_sent": 0}

    alerts_sent = _notify_alerts(organization)
    drifts_sent = _notify_drifts(organization)

    return {
        "alerts": alerts_sent,
        "drifts": drifts_sent,
        "emails_sent": (1 if alerts_sent else 0) + (1 if drifts_sent else 0),
    }


def _notify_alerts(organization):
    """Email about unnotified high/critical alerts. Returns count sent."""
    if not organization.notify_critical_alerts:
        return 0

    alerts = list(
        SocAlert.objects.filter(
            organization=organization,
            rule_level__gte=CRITICAL_THRESHOLD,
            notified_at__isnull=True,
        ).order_by("-timestamp")[:MAX_ITEMS_PER_EMAIL]
    )
    if not alerts:
        return 0

    recipients = organization.get_notification_recipients()
    subject = render_to_string(
        "soc/emails/critical_alert_subject.txt",
        {"organization": organization, "alert_count": len(alerts)},
    ).strip()
    body = render_to_string(
        "soc/emails/critical_alert.txt",
        {
            "organization": organization,
            "alerts": alerts,
            "alert_count": len(alerts),
            "base_url": _base_url(),
        },
    )

    sent = _send(subject, body, recipients, organization)
    if sent:
        now = timezone.now()
        SocAlert.objects.filter(pk__in=[a.pk for a in alerts]).update(notified_at=now)
        return len(alerts)
    return 0


def _notify_drifts(organization):
    """Email about unnotified active drift. Returns count sent."""
    if not organization.notify_drift:
        return 0

    drifts = list(
        ControlDrift.objects.filter(
            organization=organization,
            state=ControlDrift.State.ACTIVE,
            notified_at__isnull=True,
        ).select_related("control", "control_result").order_by("-first_detected_at")[:MAX_ITEMS_PER_EMAIL]
    )
    if not drifts:
        return 0

    recipients = organization.get_notification_recipients()
    # Count distinct endpoints for the subject
    endpoints = len({d.wazuh_agent_id for d in drifts})
    subject = render_to_string(
        "soc/emails/drift_subject.txt",
        {"organization": organization, "drift_count": endpoints},
    ).strip()
    body = render_to_string(
        "soc/emails/drift.txt",
        {
            "organization": organization,
            "drifts": drifts,
            "base_url": _base_url(),
        },
    )

    sent = _send(subject, body, recipients, organization)
    if sent:
        now = timezone.now()
        ControlDrift.objects.filter(pk__in=[d.pk for d in drifts]).update(notified_at=now)
        return len(drifts)
    return 0


def _send(subject, body, recipients, organization):
    if not recipients:
        return False
    try:
        send_mail(
            subject=subject,
            message=body,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=recipients,
            fail_silently=False,
        )
        logger.info(
            "Notification sent to %s for %s",
            ", ".join(recipients), organization.slug,
        )
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Notification to %s for %s failed: %s",
            recipients, organization.slug, exc,
        )
        return False


def _base_url():
    """Return the site's public base URL for links in emails.

    Configured via SITE_BASE_URL in .env. Falls back to localhost for dev.
    """
    from django.conf import settings
    return getattr(settings, "SITE_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
