#!/usr/bin/env python3
"""Expense workflow PoC scenario verification (APR-01 to APR-04)."""

import os
import re
import sys
import unittest

import MySQLdb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

SCENARIO_PREFIXES = {
    "A": "PoC Scenario A",
    "B": "PoC Scenario B",
    "C": "PoC Scenario C",
}


def db_connect():
    return MySQLdb.connect(
        host=os.environ.get("MYSQL_HOST", "localhost"),
        user=os.environ.get("MYSQL_USER", "root"),
        passwd=os.environ.get("MYSQL_PASSWORD", ""),
        db=os.environ.get("MYSQL_DB", "expense_management_db"),
        charset="utf8mb4",
    )


class WorkflowScenarioTestCase(unittest.TestCase):
    EXPECTED = {
        "A": "approved",
        "B": "approved",
        "C": "rejected",
    }

    @classmethod
    def setUpClass(cls):
        conn = db_connect()
        cur = conn.cursor(MySQLdb.cursors.DictCursor)
        cur.execute(
            """
            SELECT id, title, status
            FROM expenses
            WHERE title LIKE 'PoC Scenario %'
            ORDER BY id DESC
            """
        )
        cls.rows = cur.fetchall()
        cur.close()
        conn.close()

        cls.scenarios = {}
        for key, prefix in SCENARIO_PREFIXES.items():
            match = next(
                (row for row in cls.rows if (row.get("title") or "").startswith(prefix)),
                None,
            )
            cls.scenarios[key] = match

    def test_apr_scenarios_present(self):
        for key, prefix in SCENARIO_PREFIXES.items():
            self.assertIsNotNone(
                self.scenarios.get(key),
                f"Missing PoC expense starting with: {prefix}",
            )

    def test_apr_statuses(self):
        for key, expected_status in self.EXPECTED.items():
            row = self.scenarios.get(key)
            if not row:
                self.skipTest(f"PoC Scenario {key} not submitted yet")
            actual = row["status"]
            if actual == "pending":
                self.skipTest(
                    f"PoC Scenario {key} submitted but awaiting approval "
                    "(seed data: python init_db.py)"
                )
            self.assertEqual(
                actual,
                expected_status,
                f"PoC Scenario {key} ({row['title']}) status mismatch",
            )


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(WorkflowScenarioTestCase)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
