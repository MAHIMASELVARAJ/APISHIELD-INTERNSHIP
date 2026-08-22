import os
import unittest

from app import app, google_oauth_ready


class GoogleLoginTests(unittest.TestCase):
    def setUp(self):
        app.config.update(TESTING=True)
        self.client = app.test_client()

    def test_google_login_route(self):
        response = self.client.get("/google-login", follow_redirects=False)

        if google_oauth_ready():
            # OAuth is configured, expects redirect (302) to Google accounts
            self.assertEqual(response.status_code, 302)
            self.assertIn("accounts.google.com", response.headers.get("Location", ""))
        else:
            # OAuth is unconfigured, expects 200 with fallback notice
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Google sign-in is not configured", response.data)


if __name__ == "__main__":
    unittest.main()
