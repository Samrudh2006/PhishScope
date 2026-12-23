"""The explanation is built from the analysis, not from a template."""
import unittest

from phishscope import explain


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


if __name__ == "__main__":
    unittest.main()
