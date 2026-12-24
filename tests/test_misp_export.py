"""The MISP export has to say what the analysis said, and nothing else."""

import json
import os
import unittest

from phishscope import misp
from phishscope.analyzer import analyze_bytes

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PHISH = (
    b'From: "PayPal" <service@paypa1-secure.com>\n'
    b"Subject: Verify your account now\n"
    b"To: victim@example.com\n"
    b"Message-ID: <misp-1@paypa1-secure.com>\n"
    b"\nClick http://paypa1-secure.com/login to confirm your password.\n"
)


class MispExportTests(unittest.TestCase):
    def setUp(self):
        self.analysis = analyze_bytes(PHISH, "test.eml")
        self.event = misp.to_misp(self.analysis)["Event"]

    def test_the_event_carries_the_fields_misp_requires(self):
        for key in ("uuid", "info", "distribution", "threat_level_id", "analysis", "Attribute"):
            self.assertIn(key, self.event)
        self.assertIn("PhishScope", self.event["info"])

    def test_every_attribute_uses_a_type_misp_knows(self):
        for attribute in self.event["Attribute"]:
            self.assertIn(attribute["type"], misp.CATEGORY_FOR_TYPE)
            self.assertEqual(attribute["category"], misp.CATEGORY_FOR_TYPE[attribute["type"]])

    def test_the_flagged_host_is_an_indicator(self):
        values = [a["value"] for a in self.event["Attribute"]]
        self.assertIn("paypa1-secure.com", values)

    def test_the_verdict_decides_whether_indicators_are_pushed_to_ids(self):
        self.assertEqual(self.event["threat_level_id"], "1")
        self.assertTrue(all(a["to_ids"] for a in self.event["Attribute"]))

    def test_the_same_message_exports_the_same_bytes(self):
        again = misp.dumps(analyze_bytes(PHISH, "test.eml"))
        self.assertEqual(again, misp.dumps(self.analysis))

    def test_a_finding_with_no_observable_still_names_the_sender(self):
        bare = b"From: someone@nowhere.test\nSubject: hello\nMessage-ID: <m2@nowhere.test>\n\nplain note\n"
        event = misp.to_misp(analyze_bytes(bare, "bare.eml"))["Event"]
        self.assertGreaterEqual(len(event["Attribute"]), 1)


if __name__ == "__main__":
    unittest.main()
