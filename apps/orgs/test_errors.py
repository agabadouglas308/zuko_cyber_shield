from django.test import Client, TestCase


class HealthCheckTests(TestCase):
    def test_healthz_returns_200_with_db_ok(self):
        resp = self.client.get("/healthz/")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["app"], "ok")
        self.assertEqual(data["db"], "ok")


class ErrorPageTests(TestCase):
    def test_404_uses_custom_template(self):
        resp = self.client.get("/this-page-does-not-exist/")
        self.assertEqual(resp.status_code, 404)
        self.assertContains(resp, "Page not found", status_code=404)
        self.assertContains(resp, "Back to dashboard", status_code=404)
