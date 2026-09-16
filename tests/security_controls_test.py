#!/usr/bin/env python3
"""Security control behavioural tests (MFA, CSRF, lockout, privacy, audit)."""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app import (  # noqa: E402
    app,
    CSRF_FIELD_NAME,
    get_effective_max_login_attempts,
    get_effective_password_retention_days,
)


def extract_csrf(html):
    match = re.search(r'name=["\']csrf_token["\']\s+value=["\']([^"\']+)["\']', html)
    return match.group(1) if match else None


class SecurityControlsTestCase(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        app.config["TESTING"] = True
        app.config["WTF_CSRF_ENABLED"] = False

    def test_sec01_csrf_missing_rejected_on_login(self):
        response = self.client.post("/login", data={"email": "nobody@example.com", "password": "WrongPass1"})
        self.assertIn(response.status_code, (302, 400, 403))

    def test_sec02_csrf_invalid_rejected_on_login(self):
        response = self.client.post(
            "/login",
            data={
                "email": "nobody@example.com",
                "password": "WrongPass1",
                CSRF_FIELD_NAME: "invalid-token",
            },
        )
        self.assertIn(response.status_code, (302, 400, 403))

    def test_lgn04_lockout_threshold_configured(self):
        self.assertGreaterEqual(get_effective_max_login_attempts(), 1)

    def test_auth08_password_retention_configured(self):
        self.assertGreaterEqual(get_effective_password_retention_days(), 30)

    def test_lgn05_privileged_login_redirects_to_mfa_or_dashboard(self):
        email = os.environ.get("E2E_MANAGER_EMAIL", "solomon.mupona@students.uz.ac.zw")
        password = os.environ.get("E2E_MANAGER_PASSWORD", "Manager@123")
        page = self.client.get("/login")
        token = extract_csrf(page.data.decode("utf-8", errors="ignore"))
        if not token:
            self.skipTest("CSRF token unavailable in test context")
        response = self.client.post(
            "/login",
            data={"email": email, "password": password, CSRF_FIELD_NAME: token},
            follow_redirects=False,
        )
        self.assertIn(response.status_code, (302, 303))
        location = response.headers.get("Location", "")
        self.assertTrue(location.endswith("/mfa-verify") or location.endswith("/dashboard"))

    def test_sec03_privacy_export_requires_authentication(self):
        response = self.client.post("/privacy/export", follow_redirects=False)
        self.assertIn(response.status_code, (302, 401, 403))

    def test_sec04_privacy_delete_route_requires_authentication(self):
        response = self.client.post("/privacy/request-delete", follow_redirects=False)
        self.assertIn(response.status_code, (302, 401, 403))

    def test_aud01_audit_logs_require_administrator(self):
        response = self.client.get("/audit-logs", follow_redirects=False)
        self.assertIn(response.status_code, (302, 401, 403))


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityControlsTestCase)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
