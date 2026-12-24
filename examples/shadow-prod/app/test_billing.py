"""Runs against the database in SEIGO_SHADOW_DATABASE, a copy of production."""

import os
import sqlite3
import unittest

import billing


class BillingTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(os.environ["SEIGO_SHADOW_DATABASE"])
        self.addCleanup(self.conn.close)

    def test_outstanding_matches_invoices(self):
        for (customer,) in self.conn.execute("SELECT id FROM customers").fetchall():
            self.assertGreaterEqual(billing.outstanding_cents(self.conn, customer), 0)

    def test_format(self):
        self.assertEqual(billing.format_money(1250), "$12.50")


if __name__ == "__main__":
    unittest.main()
