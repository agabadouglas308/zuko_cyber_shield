from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from axes.models import AccessAttempt

User = get_user_model()


class LoginLockoutTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(
            username="target", password="correctpw", email="t@example.com",
        )

    def setUp(self):
        # Clear any attempts left over from previous tests in this class
        AccessAttempt.objects.all().delete()

    def test_successful_login_resets_counter(self):
        resp = self.client.post(reverse("login"), {
            "username": "target", "password": "correctpw",
        })
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(AccessAttempt.objects.count(), 0)

    def test_five_failures_locks_account(self):
        for i in range(5):
            self.client.post(reverse("login"), {
                "username": "target", "password": "wrong",
            })

        # Sixth attempt with the CORRECT password should still be locked out
        resp = self.client.post(reverse("login"), {
            "username": "target", "password": "correctpw",
        })
        # Lockout returns 403 (or 429 depending on config); accept either
        self.assertIn(resp.status_code, (403, 429))
        # User was NOT logged in
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_attempts_recorded_in_database(self):
        for i in range(3):
            self.client.post(reverse("login"), {
                "username": "target", "password": "wrong",
            })
        self.assertGreaterEqual(AccessAttempt.objects.count(), 1)

    def test_different_username_not_blocked(self):
        """Locking one username should not lock a different username from the
        same IP if AXES_LOCKOUT_PARAMETERS is scoped to the pair."""
        for i in range(5):
            self.client.post(reverse("login"), {
                "username": "target", "password": "wrong",
            })

        # A different username can still attempt (this is the "combined" scope)
        resp = self.client.post(reverse("login"), {
            "username": "other", "password": "wrong",
        })
        # 200 means the login form re-rendered (attempt processed), not locked
        self.assertEqual(resp.status_code, 200)
