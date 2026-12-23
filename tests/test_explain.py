"""The explanation is built from the analysis, not from a template."""
import unittest

from pathlib import Path

from phishscope import explain
from phishscope.analyzer import analyze_file

FIXTURES = Path(__file__).parent / "fixtures" / "signals"


def payload(**overrides):
    data = {
        "verdict": "malicious", "score": 100, "action": "Quarantine and report to the security team",
        "email": {"from_address": "postmaster@mg.demo-salon.ru", "subject": "update your KYC"},
        "authentication": {"spf": "none", "dkim": "fail", "dmarc": "none"},
        "findings": [
            {"code": "risky_url", "category": "url", "points": 9, "contribution": 4.198,
             "note": "riskiest link references 'facebook' on a non-facebook domain"},
            {"code": "compauth_fail", "category": "auth", "points": 10, "contribution": 2.613,
             "note": "Outlook composite authentication failed"},
            {"code": "many_link_domains", "category": "content", "points": 3, "contribution": -0.778,
             "note": "links span 8 domains"},
        ],
        "score_detail": {"raw_points": 15.29, "model": "fitted", "score": 100,
                         "verdict": "malicious", "action": "Quarantine and report to the security team"},
    }
    data.update(overrides)
    return data


class ExplainTests(unittest.TestCase):
    def test_it_names_the_verdict_the_score_and_the_sender(self):
        text = explain.explain_analysis(payload())
        self.assertIn("Verdict malicious, score 100", text)
        self.assertIn("postmaster@mg.demo-salon.ru", text)
        self.assertIn("Quarantine and report to the security team", text)

    def test_each_signal_carries_its_own_points_and_contribution(self):
        text = explain.explain_analysis(payload())
        self.assertIn("risky_url (url, 9 point(s), +4.20 to the score)", text)
        self.assertIn("compauth_fail (auth, 10 point(s), +2.61 to the score)", text)

    def test_signals_that_lowered_the_score_are_separated(self):
        text = explain.explain_analysis(payload())
        self.assertIn("What argued the other way", text)
        self.assertIn("many_link_domains", text.split("What argued the other way")[1])

    def test_the_sentence_changes_when_the_analysis_does(self):
        # A paragraph that survived a different score would be a template that
        # lies about the message.
        benign = payload(verdict="benign", score=12, action="Deliver with normal filtering.",
                         findings=[], authentication={"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        malicious = payload()
        self.assertNotEqual(explain.explain_analysis(benign), explain.explain_analysis(malicious))
        text = explain.explain_analysis(benign)
        self.assertIn("authentication passed", text)
        self.assertNotIn("risky_url", text)

    def test_a_failed_authentication_points_at_forwarding_not_at_the_message(self):
        text = explain.explain_analysis(payload())
        self.assertIn("forwarding list or a mailing list", text)
        self.assertIn("SPF, DKIM, DMARC", text)

    def test_the_next_step_matches_the_verdict(self):
        self.assertIn("Quarantine the message", explain.explain_analysis(payload()))
        held = payload(verdict="suspicious", score=60)
        self.assertIn("Hold it for a person", explain.explain_analysis(held))

    def test_auth_result_reads_the_shape_the_analysis_actually_stores(self):
        # The analysis nests each mechanism and keeps DKIM as a list of signatures.
        # Reading the raw value as a string made every mechanism look absent, and the
        # paragraph then announced "authentication passed" over a message whose SPF
        # and DMARC both said none.
        nested = {"authentication": {
            "spf": {"mechanism": "spf", "result": "none", "domain": "mail.red-collar.ru"},
            "dkim": [{"mechanism": "dkim", "result": "fail", "domain": "mail.red-collar.ru"}],
            "dmarc": {"mechanism": "dmarc", "result": "pass"},
        }}
        self.assertEqual(explain.auth_result(nested, "spf"), "none")
        self.assertEqual(explain.auth_result(nested, "dkim"), "fail")
        self.assertEqual(explain.auth_result(nested, "dmarc"), "pass")
        self.assertEqual(explain.auth_result(nested, "arc"), "")

    def test_a_real_failed_message_never_says_authentication_passed(self):
        payload = analyze_file(str(FIXTURES / "phish-spf_none.eml")).to_dict()
        text = explain.explain_analysis(payload)
        self.assertNotIn("authentication passed", text)
        self.assertIn("SPF, DKIM, DMARC", text)


    def test_a_message_with_no_authentication_results_says_so(self):
        # Absent is not passing. This fixture carries no SPF, DKIM or DMARC headers at
        # all, and the paragraph used to claim authentication had passed.
        payload = analyze_file(str(FIXTURES / "ham-credential_request.eml")).to_dict()
        text = explain.explain_analysis(payload)
        self.assertNotIn("authentication passed", text)
        self.assertIn("nothing about the sender's domain was checked", text)

    def test_a_benign_verdict_asks_what_would_change_it(self):
        benign = payload(verdict="benign", score=12, action="Deliver with normal filtering.",
                         findings=[])
        self.assertIn("What would change this verdict", explain.explain_analysis(benign))
        self.assertIn("What would make this benign", explain.explain_analysis(payload()))



if __name__ == "__main__":
    unittest.main()
