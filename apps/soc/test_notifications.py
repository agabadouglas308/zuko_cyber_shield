from django.contrib.auth import get_user_model
from django.core import mail
from django.test import TestCase, override_settings
from django.utils import timezone

from apps.orgs.models import Membership, Organization
from apps.soc.models import ControlDrift, SocAlert
from apps.soc.services.notifications import notify_organization

User = get_user_model()


def make_alert(org, level=10, **kwargs):
    return SocAlert.objects.create(
        fingerprint=f"fp-{timezone.now().timestamp()}-{level}-{kwargs.get('title','x')[:3]}",
        timestamp=timezone.now(),
        rule_id="9999",
        rule_description=kwargs.get("title", "Test alert"),
        rule_level=level,
        wazuh_agent_id="001",
        agent_name="fedora",
        organization=org,
    )


@override_settings(
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_FROM_EMAIL="noreply@test.local",
)
class NotificationTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.org = Organization.objects.create(name="Acme", slug="acme")
        cls.admin = User.objects.create_user(
            "admin@example.com", email="admin@example.com", password="pw",
        )
        cls.viewer = User.objects.create_user(
            "viewer@example.com", email="viewer@example.com", password="pw",
        )
        Membership.objects.create(
            user=cls.admin, organization=cls.org, role=Membership.Role.ADMIN,
        )
        Membership.objects.create(
            user=cls.viewer, organization=cls.org, role=Membership.Role.VIEWER,
        )

    def setUp(self):
        mail.outbox = []

    def test_no_alerts_no_email(self):
        result = notify_organization(self.org)
        self.assertEqual(result["emails_sent"], 0)
        self.assertEqual(len(mail.outbox), 0)

    def test_critical_alert_triggers_email(self):
        make_alert(self.org, level=12, title="Root login without MFA")
        result = notify_organization(self.org)
        self.assertEqual(result["alerts"], 1)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("admin@example.com", mail.outbox[0].to)
        self.assertIn("Root login without MFA", mail.outbox[0].body)

    def test_low_severity_no_email(self):
        make_alert(self.org, level=3, title="Info message")
        result = notify_organization(self.org)
        self.assertEqual(result["alerts"], 0)
        self.assertEqual(len(mail.outbox), 0)

    def test_alert_marked_notified(self):
        alert = make_alert(self.org, level=12)
        self.assertIsNone(alert.notified_at)
        notify_organization(self.org)
        alert.refresh_from_db()
        self.assertIsNotNone(alert.notified_at)

    def test_no_duplicate_notification(self):
        make_alert(self.org, level=12)
        notify_organization(self.org)
        self.assertEqual(len(mail.outbox), 1)

        # Second run should send nothing
        notify_organization(self.org)
        self.assertEqual(len(mail.outbox), 1)

    def test_only_admins_notified_by_default(self):
        make_alert(self.org, level=12)
        notify_organization(self.org)
        self.assertIn("admin@example.com", mail.outbox[0].to)
        self.assertNotIn("viewer@example.com", mail.outbox[0].to)

    def test_custom_recipients_override(self):
        self.org.notification_emails = "ops@example.com\nnoc@example.com"
        self.org.save()
        make_alert(self.org, level=12)
        notify_organization(self.org)
        self.assertEqual(
            sorted(mail.outbox[0].to),
            ["noc@example.com", "ops@example.com"],
        )

    def test_drift_triggers_email(self):
        from apps.assessments.models import Assessment, ControlResult
        from apps.catalog.models import Control
        from django.core.management import call_command
        call_command("seed_catalog", "--strict", verbosity=0)

        assessment = Assessment.objects.create(
            organization=self.org, label="Baseline", created_by=self.admin,
        )
        cr = ControlResult.objects.create(
            assessment=assessment,
            control=Control.objects.get(control_id="3.4.6"),
            status=ControlResult.Status.MET,
        )
        ControlDrift.objects.create(
            organization=self.org,
            control=cr.control,
            control_result=cr,
            wazuh_agent_id="001",
            recorded_status="met",
            sca_policy_id="cis",
            sca_check_id="1",
            sca_check_title="Ensure cramfs disabled",
            state=ControlDrift.State.ACTIVE,
        )
        result = notify_organization(self.org)
        self.assertEqual(result["drifts"], 1)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("drift", mail.outbox[0].subject.lower())

    def test_notification_disabled_per_org(self):
        self.org.notify_critical_alerts = False
        self.org.save()
        make_alert(self.org, level=12)
        result = notify_organization(self.org)
        self.assertEqual(result["alerts"], 0)
        self.assertEqual(len(mail.outbox), 0)
