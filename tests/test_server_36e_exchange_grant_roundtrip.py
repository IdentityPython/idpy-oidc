"""
`ExchangeGrant` loses its link to the original session on a dump/load
round-trip.

Root cause: `ExchangeGrant.parameter` declares `"original_session_id"`
but the attribute set by `__init__` is named `original_branch_id`
(`session/grant.py`). `ImpExp.dump` iterates the declared parameters
with `getattr(self, attr, None)`, finds no `original_session_id`
attribute, and silently skips it — the actual `original_branch_id`
value is never serialised, so it is lost on every round-trip (e.g. the
satosa-oidc-frontend SQL session persistence).

The regression test asserts the CORRECT behaviour — `original_branch_id`
survives a dump/load round-trip — and is marked xfail(strict): it fails
today and flips to XPASS — which strict turns into a failure prompting
marker removal — once the fix (aligning the parameter name with the
attribute) lands. A plain guard pins `exchange_request`, which is
declared correctly and already survives, so the failure is provably the
name mismatch and not the round-trip machinery.
"""

import pytest

from idpyoidc.message.oauth2 import TokenExchangeRequest
from idpyoidc.server.session.grant import ExchangeGrant

ORIGINAL_BRANCH_ID = "diana;;client_1;;original_grant_id"

EXCHANGE_REQ = TokenExchangeRequest(
    grant_type="urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token="a.subject.token",
    subject_token_type="urn:ietf:params:oauth:token-type:access_token",
    client_id="te_caller",
)


def _roundtrip(grant):
    return ExchangeGrant().load(grant.dump())


class TestExchangeGrantRoundTrip(object):
    def test_exchange_request_survives(self):
        """Guard: `exchange_request` is declared correctly in
        ExchangeGrant.parameter and survives the round-trip — the machinery
        itself works."""
        grant = ExchangeGrant(
            exchange_request=EXCHANGE_REQ,
            original_branch_id=ORIGINAL_BRANCH_ID,
        )
        loaded = _roundtrip(grant)

        assert loaded.exchange_request["client_id"] == "te_caller"

    @pytest.mark.xfail(
        strict=True,
        reason="ExchangeGrant.parameter declares 'original_session_id' but "
        "the attribute is 'original_branch_id'; dump() skips the missing "
        "name and the value is never serialised. Remove this marker once "
        "the issue is fixed.",
    )
    def test_original_branch_id_survives(self):
        """The link to the original session must survive a dump/load
        round-trip."""
        grant = ExchangeGrant(
            exchange_request=EXCHANGE_REQ,
            original_branch_id=ORIGINAL_BRANCH_ID,
        )
        loaded = _roundtrip(grant)

        assert loaded.original_branch_id == ORIGINAL_BRANCH_ID
