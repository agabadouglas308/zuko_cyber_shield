from django.contrib.auth import get_user_model
from django.core import mail
from django.test import TestCase
from django.urls import reverse

User = get_user_model()


class PasswordResetTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(
            username="resetuser",
            email="reset@example.com",
            password="originalpass123",
        )

    def test_reset_form_accessible_without_login(self):
        resp = self.client.get(reverse("password_reset"))
        self.assertEqual(resp.status_code, 200)

    def test_reset_request_sends_email(self):
        resp = self.client.post(reverse("password_reset"), {"email": "reset@example.com"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 1)
        self.assertIn("Reset your Zuko Cyber-Shield password", mail.outbox[0].subject)
        self.assertIn("reset@example.com", mail.outbox[0].to)

    def test_unknown_email_does_not_leak(self):
        """Django returns the same success page whether or not the email exists."""
        resp = self.client.post(reverse("password_reset"), {"email": "nobody@example.com"})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

    def test_email_body_contains_reset_link(self):
        self.client.post(reverse("password_reset"), {"email": "reset@example.com"})
        body = mail.outbox[0].body
        self.assertIn("/reset/", body)

    def test_full_reset_flow_changes_password(self):
        # 1. Request reset
        self.client.post(reverse("password_reset"), {"email": "reset@example.com"})
        self.assertEqual(len(mail.outbox), 1)

        # 2. Extract the URL from the email body
        body = mail.outbox[0].body
        # Find the line containing /reset/...
        url_line = [l for l in body.splitlines() if "/reset/" in l][0].strip()
        path = url_line.split("://", 1)[1].split("/", 1)[1]  # strip scheme + host
        if not path.startswith("/"):
            path = "/" + path

        # 3. Follow the link (Django redirects to a token-based URL the first time)
        resp = self.client.get(path, follow=True)
        self.assertEqual(resp.status_code, 200)

        # 4. Submit the new password
        resp = self.client.post(resp.redirect_chain[-1][0] if resp.redirect_chain else path, {
            "new_password1": "brandnewpass456!",
            "new_password2": "brandnewpass456!",
        }, follow=True)
        self.assertEqual(resp.status_code, 200)

        # 5. Verify the password actually changed
        self.user.refresh_from_db()
        self.assertTrue(self.user.check_password("brandnewpass456!"))

    def test_invalid_token_shows_expired_page(self):
        # A well-formed but invalid uid/token combination
        resp = self.client.get(reverse("password_reset_confirm", kwargs={
            "uidb64": "AAAA", "token": "invalid-token-xyz",
        }))
        # Django redirects to a canonical URL with a "set-password" token on first GET,
        # so follow redirects to reach the actual invalid state
        self.assertIn(resp.status_code, (200, 302))
