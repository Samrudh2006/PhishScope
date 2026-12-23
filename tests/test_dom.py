"""Template similarity: structure and text, and the bank that matches them."""

from __future__ import annotations

from phishscope import dom

LOGIN = """
<html><body><h2>Sign in to your account</h2>
<form action="http://collect.example/login" method="post">
  <input type="email" name="email"><input type="password" name="pass">
  <button type="submit">Continue</button>
</form>
<p>Your account will be locked unless you verify within 24 hours.</p>
</body></html>
"""

LOGIN_COPY = LOGIN.replace("Sign in to your account", "Sign in to your account")
LOGIN_REWORDED = """
<html><body><h2>Verify your identity</h2>
<form action="http://other.example/post" method="post">
  <input type="email" name="email"><input type="password" name="pass">
  <button type="submit">Continue</button>
</form>
<p>Your account will be locked unless you confirm within 48 hours.</p>
</body></html>
"""

RECEIPT = """
<html><body><table><tr><td>Order</td><td>#1234</td></tr></table>
<p>Thanks for shopping with us. Your parcel ships on Monday.</p></body></html>
"""


def test_signature_needs_real_html():
    assert dom.signature("") is None
    assert dom.signature("<p>hi</p>") is None
    assert dom.signature(LOGIN) is not None


def test_a_copied_page_matches_itself_exactly():
    left, right = dom.signature(LOGIN), dom.signature(LOGIN_COPY)
    assert dom.similarity(left, right) == 1.0


def test_a_reworded_copy_still_matches_on_structure():
    left, right = dom.signature(LOGIN), dom.signature(LOGIN_REWORDED)
    score = dom.similarity(left, right)
    assert score >= dom.TEMPLATE_THRESHOLD
    assert dom.form_overlap(left, right) == 1.0


def test_a_different_page_does_not_match():
    assert dom.similarity(dom.signature(LOGIN), dom.signature(RECEIPT)) < dom.TEMPLATE_THRESHOLD


def test_bank_returns_the_best_match_and_honours_the_threshold():
    bank = dom.Bank([dom.signature(RECEIPT), dom.signature(LOGIN)])
    assert len(bank.templates) == 2
    match = bank.is_match(dom.signature(LOGIN_REWORDED))
    assert match is not None and match.score >= dom.TEMPLATE_THRESHOLD
    assert bank.is_match(dom.signature(RECEIPT)) is not None
    assert dom.Bank().best(dom.signature(LOGIN)).score == 0.0


def test_bank_round_trips_through_json_shape():
    bank = dom.Bank([dom.signature(LOGIN)])
    restored = dom.Bank.from_dict(bank.to_dict())
    assert restored.templates[0].key == bank.templates[0].key
    assert dom.similarity(restored.templates[0], dom.signature(LOGIN)) == 1.0


def test_finding_carries_the_similarity_it_saw():
    bank = dom.Bank([dom.signature(LOGIN)])
    match = bank.is_match(dom.signature(LOGIN_REWORDED))
    finding = dom.finding_for(match)
    assert finding["code"] == "dom_template_match"
    assert "similarity" in finding["note"]
    assert dom.finding_for(None) is None


def test_digits_are_normalised_so_dates_do_not_break_a_match():
    left = dom.signature(LOGIN.replace("24 hours", "72 hours"))
    right = dom.signature(LOGIN)
    assert dom.similarity(left, right) > 0.9
