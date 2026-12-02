"""The API of 1 Dec 2026, against the fake redu: a sandbox with no end (timeout_s 0 at a create or an extend), the
account's own longest life, what GET /v1/sandboxes/limits says of both, the account's free sandbox and its own lifetime
(30 days, never no end), and an ended sandbox that was lost. Every test that calls the API runs on the sync and on the
async client (conftest.py ``client``)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Tuple, Type, get_args

import pytest

from redu_sandbox import (
    SANDBOX_ANSWER_CODES, BadRequestError, ConflictError, ExtendedSandbox, FreeSandbox, FreeSandboxReason,
    PaymentRequiredError, PermissionDeniedError, ReduError, SandboxEndReason, SandboxLifecycle, SandboxLimits,
    SandboxSize, ServerError, VolumeInput, code_for_status,
)
from redu_sandbox._http import is_no_answer
from redu_sandbox.errors import make_error

from .fake_redu import ANSWERS, FREE_AT_LIMIT_TEXT, FREE_COUNTED_TEXT, FakeRedu

Make = Callable[..., Any]

#: The nine codes of 1 Dec 2026 a client must know as redu's own answers, each with its status and its error class.
NEW_CODES: Dict[str, Tuple[int, Type[ReduError]]] = {
    "no_end_needs_card": (403, PermissionDeniedError),
    "no_end_unavailable": (503, ServerError),
    "free_sandbox_options": (403, PermissionDeniedError),
    "free_sandbox_mcp_only": (403, PermissionDeniedError),
    "free_sandbox_exists": (403, PermissionDeniedError),
    "free_sandbox_creating": (409, ConflictError),
    "free_sandbox_hours_used": (402, PaymentRequiredError),
    "free_sandbox_size": (403, PermissionDeniedError),
    "free_sandbox_unavailable": (403, PermissionDeniedError),
}


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


def creates(fake: FakeRedu) -> Any:
    return [r.body for r in fake.requests_to("POST", r"^/v1/sandboxes$")]


def issue_path(e: ReduError) -> Any:
    """The path of a validation error's first issue (validate(): details is the list of issues)."""
    assert isinstance(e.details, list) and e.details
    return e.details[0]["path"]


def test_the_answer_codes_hold_all_nine_codes_of_1_dec() -> None:
    assert len(NEW_CODES) == 9 and set(NEW_CODES) <= SANDBOX_ANSWER_CODES


@pytest.mark.parametrize("code", sorted(NEW_CODES))
def test_each_code_is_redus_own_answer_never_a_lost_one(code: str) -> None:
    status, cls = NEW_CODES[code]
    e = make_error(status=status, code=code, message="m")
    assert type(e) is cls
    # read again only when it carries no answer of redu's: never one of these (503 no_end_unavailable included)
    assert not is_no_answer(e, SANDBOX_ANSWER_CODES)
    # a known positive: the same status with no code of redu's (a proxy's page) is no answer
    assert is_no_answer(make_error(status=503, code=code_for_status(503), message="m"), SANDBOX_ANSWER_CODES)


# -- no end ---------------------------------------------------------------------------------------------------------------


class TestNoEnd:
    def test_a_create_with_timeout_0_reads_no_end_everywhere(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        c = client()
        s = c.sandboxes.create("ubuntu-node", timeout_s=0)
        assert creates(fake)[-1] == {"template": "ubuntu-node", "timeout_s": 0}
        assert s.expires_at is None and s.max_expires_at is None
        assert "expires_at" in s.raw and s.raw["expires_at"] is None
        again = c.sandboxes.get(s.id)
        assert again.expires_at is None and again.max_expires_at is None and again.status == "running"
        lc = c.sandboxes.get_lifecycle(s.id)
        assert isinstance(lc, SandboxLifecycle) and lc.expires_at is None and lc.max_expires_at is None
        assert c.sandboxes.pause(s.id).expires_at is None

    def test_extend_with_0_takes_the_end_away_and_after_that_changes_nothing(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        s = fake.add_sandbox()
        before = s["expires_at"]
        c = client()
        x = c.sandboxes.extend(s["id"], 0)
        assert fake.requests_to("POST", r"/extend$")[-1].body == {"timeout_s": 0}
        assert isinstance(x, ExtendedSandbox) and x.expires_at is None and x.max_expires_at is None
        assert x.previous_expires_at == before and x.extended and not x.capped
        y = c.sandboxes.extend(s["id"], 0)
        assert y.expires_at is None and y.previous_expires_at is None and not y.extended
        z = c.sandboxes.extend(s["id"], 3600)  # a finite ask keeps no end: an extend never shortens a life
        assert z.expires_at is None and not z.extended and not z.capped
        changed = c.sandboxes.set_lifecycle(s["id"], timeout_s=600).changed.expires_at
        assert changed is not None and (changed.from_, changed.to, changed.extended) == (None, None, False)

    def test_the_client_never_refuses_0_or_a_long_life_itself(self, client: Make, fake: FakeRedu) -> None:
        # the platform does not offer no end (30 days): redu refuses 0, as a validation issue on timeout_s
        c = client()
        e = raises(lambda: c.sandboxes.create("ubuntu-node", timeout_s=0))
        assert isinstance(e, BadRequestError) and e.code == "validation_error" and issue_path(e) == ["timeout_s"]
        assert "not offered" in e.message and creates(fake)[-1]["timeout_s"] == 0
        s = fake.add_sandbox()
        e = raises(lambda: c.sandboxes.extend(s["id"], 0))
        assert e.code == "validation_error" and fake.requests_to("POST", r"/extend$")[-1].body == {"timeout_s": 0}
        # a platform of 365 days: a year in one ask, sent as it is, at a create and an extend
        fake.max_lifetime_days = 365
        year = c.sandboxes.create("ubuntu-node", timeout_s=31536000)
        assert creates(fake)[-1]["timeout_s"] == 31536000 and year.id
        x = c.sandboxes.extend(s["id"], 31536000)
        assert x.extended and x.capped  # cut at its start plus 365 days
        e = raises(lambda: c.sandboxes.extend(s["id"], 31536001))
        assert e.code == "validation_error" and "31536000 (365 days)" in e.message

    def test_no_end_needs_a_card_a_403_of_its_own(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        fake.card = False
        c = client()
        # free=False: an account with no card would otherwise ask for its free sandbox
        e = raises(lambda: c.sandboxes.create("ubuntu-node", timeout_s=0, free=False))
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "no_end_needs_card")
        assert e.hint and "payment method" in e.hint
        s = fake.add_sandbox()
        before = s["expires_at"]
        e = raises(lambda: c.sandboxes.extend(s["id"], 0))
        assert isinstance(e, PermissionDeniedError) and e.code == "no_end_needs_card"
        assert before is not None and c.sandboxes.get(s["id"]).expires_at == before  # nothing changed

    def test_an_account_with_no_card_is_held_to_30_days(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 365
        fake.card = False
        c = client()
        lim = c.sandboxes.limits()
        assert (lim.max_lifetime_s, lim.no_end) == (2592000, False)
        e = raises(lambda: c.sandboxes.create("ubuntu-node", timeout_s=2592001, free=False))
        assert e.code == "validation_error" and "account with no card" in e.message
        assert c.sandboxes.create("ubuntu-node", timeout_s=2592000, free=False).id

    def test_never_with_volumes_which_redu_refuses(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        v = fake.add_volume()
        c = client()
        e = raises(lambda: c.sandboxes.create("ubuntu-node", timeout_s=0, volumes=[VolumeInput(v["id"])]))
        assert e.code == "validation_error" and issue_path(e) == ["timeout_s"] and "volumes" in e.message
        assert creates(fake)[-1]["timeout_s"] == 0  # sent: redu decides, not the client
        s = fake.add_sandbox(volumes=[{"volume_id": v["id"], "mount_path": "/work", "status": "attached"}])
        e = raises(lambda: c.sandboxes.extend(s["id"], 0))
        assert e.code == "validation_error" and issue_path(e) == ["timeout_s"]

    def test_a_fork_and_a_lifecycle_change_stay_finite(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        s = fake.add_sandbox()
        c = client()
        e = raises(lambda: c.sandboxes.fork(s["id"], timeout_s=0))
        assert e.code == "validation_error" and fake.requests_to("POST", r"/fork$")[-1].body == {"timeout_s": 0}
        e = raises(lambda: c.sandboxes.set_lifecycle(s["id"], timeout_s=0))
        assert e.code == "validation_error" and fake.requests_to("PUT", r"/lifecycle$")[-1].body == {"timeout_s": 0}
        assert c.sandboxes.fork(s["id"], timeout_s=31536000).id  # the longest finite life no cap allows at once

    def test_no_end_unavailable_ends_a_request_and_is_not_read_again(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        fake.pending_reads["create"] = 1
        fake.next_create_failure = ANSWERS["NO_END_UNAVAILABLE"]
        e = raises(lambda: client().sandboxes.create("ubuntu-node", timeout_s=0, wait_timeout=3))
        # a 503 of redu's own: how the create ended, raised at once (never waited on as a lost answer)
        assert isinstance(e, ServerError) and (e.status, e.code) == (503, "no_end_unavailable")
        assert e.workflow_id is not None and e.workflow_id.startswith("sandbox-create-")
        assert len(fake.requests_to("GET", r"^/v1/sandboxes/requests/")) == 2

    def test_no_end_unavailable_at_once_is_raised_and_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0
        s = fake.add_sandbox()
        a = ANSWERS["NO_END_UNAVAILABLE"]
        fake.inject(method="POST", path=re.compile(r"/extend$"), respond={"status": 503, "json": {"error": {
            "code": a["code"], "message": a["message"], "hint": a["hint"]}}})
        e = raises(lambda: client().sandboxes.extend(s["id"], 0))
        assert isinstance(e, ServerError) and e.code == "no_end_unavailable" and e.hint
        assert len(fake.requests_to("POST", r"/extend$")) == 1


# -- the limits: how long sandboxes may live, and the free sandbox --------------------------------------------------------


class TestLimits:
    def test_max_lifetime_and_no_end_follow_the_platform_and_the_card(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        lim = c.sandboxes.limits()
        assert isinstance(lim, SandboxLimits) and (lim.max_lifetime_s, lim.no_end) == (2592000, False)
        fake.max_lifetime_days = 0
        lim = c.sandboxes.limits()
        assert (lim.max_lifetime_s, lim.no_end) == (31536000, True)
        assert lim.raw["no_end"] is True and lim.raw["max_lifetime_s"] == 31536000

    def test_the_free_sandbox_its_hours_and_when_they_reset(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        free = c.sandboxes.limits().free_sandbox
        assert isinstance(free, FreeSandbox)
        assert (free.available, free.reason, free.hours_used, free.hours_left) == (True, None, 0.0, 50.0)
        now = datetime.now(timezone.utc)
        assert free.resets_at is not None and free.resets_at.startswith(f"{now.year + (now.month == 12)}-{now.month % 12 + 1:02d}-01T")
        # the whole view, each field typed
        assert free.size == SandboxSize(vcpus=1, memory_mb=1024) and free.hours_per_month == 50
        assert free.month == now.strftime("%Y-%m") and free.sandbox_id is None
        assert (free.counted, free.at_limit) == (FREE_COUNTED_TEXT, FREE_AT_LIMIT_TEXT)
        assert free.max_lifetime_s == 2592000 and free.raw["max_lifetime_s"] == 2592000
        fake.free_hours_used = 12.5
        fake.free_refusal = {"status": 402, "code": "trial_exhausted", "message": "Your seven-day free trial has expired, and with it the free sandbox.", "hint": "Add a verified card."}
        free = c.sandboxes.limits().free_sandbox
        assert free is not None and free.available is False and (free.hours_used, free.hours_left) == (12.5, 37.5)
        assert free.reason == FreeSandboxReason("trial_exhausted", "Your seven-day free trial has expired, and with it the free sandbox.", "Add a verified card.")

    def test_nothing_breaks_when_redu_answers_none_of_them(self, client: Make, fake: FakeRedu) -> None:
        fake.free_sandbox_in_limits = False
        lim = client().sandboxes.limits()
        assert lim.free_sandbox is None and lim.max_lifetime_s == 2592000
        old = {
            "limits": {"sandboxes": 10, "vcpus": 16, "memory_mb": 32768, "disk_gb": 100},
            "used": {"sandboxes": 0, "vcpus": 0, "memory_mb": 0, "disk_gb": 0},
            "available": {"sandboxes": 10, "vcpus": 16, "memory_mb": 32768, "disk_gb": 100},
            "by_status": {"starting": 0, "running": 0, "paused": 0, "suspended": 0},
            "snapshots": {"limit": 10, "used": 0}, "counted": "c", "raise": "r",
        }
        fake.inject(method="GET", path=re.compile(r"/limits$"), respond={"status": 200, "json": old})
        lim = client().sandboxes.limits()
        assert (lim.max_lifetime_s, lim.no_end, lim.free_sandbox) == (None, None, None)
        assert lim.available.vcpus == 16 and lim.raise_ == "r"
        fake.inject(method="GET", path=re.compile(r"/limits$"), respond={"status": 200, "json": {**old, "free_sandbox": {"hours_used": 3}}})
        free = client().sandboxes.limits().free_sandbox
        assert free is not None and (free.available, free.reason, free.hours_used, free.hours_left, free.resets_at) == (None, None, 3.0, None, None)
        assert (free.size, free.hours_per_month, free.month, free.sandbox_id, free.counted, free.at_limit, free.max_lifetime_s) == (
            None, None, None, None, None, None, None)
        # a size with one of its two fields, and fields of the wrong type: read as None, never an exception
        odd = {"size": {"vcpus": 1}, "hours_per_month": "50", "max_lifetime_s": 2592000.5, "sandbox_id": 7, "reason": "no"}
        fake.inject(method="GET", path=re.compile(r"/limits$"), respond={"status": 200, "json": {**old, "free_sandbox": odd}})
        free = client().sandboxes.limits().free_sandbox
        assert free is not None and free.size == SandboxSize(vcpus=1, memory_mb=None)
        assert (free.hours_per_month, free.max_lifetime_s, free.sandbox_id, free.reason) == (None, None, None, None)


# -- the free sandbox ---------------------------------------------------------------------------------------------------


class TestFreeSandbox:
    def test_free_is_sent_only_when_given(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        c.sandboxes.create("ubuntu-node")
        assert "free" not in creates(fake)[-1]
        paid = c.sandboxes.create("ubuntu-node", free=False)
        assert creates(fake)[-1]["free"] is False and "free" not in paid.raw
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True))
        assert creates(fake)[-1]["free"] is True
        # through any client but the redu MCP
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_mcp_only")

    def test_made_once_through_the_mcp_and_every_read_says_free(self, client: Make, fake: FakeRedu) -> None:
        fake.mcp_signed = True
        c = client()
        s = c.sandboxes.create("ubuntu-node", free=True)
        assert s.raw["free"] is True and (s.vcpus, s.memory_mb) == (1, 1024)
        assert c.sandboxes.get(s.id).raw["free"] is True
        free = c.sandboxes.limits().free_sandbox
        assert free is not None and free.raw["sandbox_id"] == s.id
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True))
        assert isinstance(e, PermissionDeniedError) and e.code == "free_sandbox_exists" and s.id in e.message
        c.sandboxes.delete(s.id)
        assert c.sandboxes.create("ubuntu-node", free=True).id != s.id

    def test_its_refusals_and_their_classes(self, client: Make, fake: FakeRedu) -> None:
        c = client()
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True, vcpus=2))
        assert isinstance(e, PermissionDeniedError) and e.code == "free_sandbox_options"
        fake.mcp_signed = True
        fake.free_creating = "sandbox-create-11111111-1111-4111-8111-111111111111"
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True))
        assert isinstance(e, ConflictError) and (e.status, e.code) == (409, "free_sandbox_creating")
        fake.free_creating = None
        fake.free_hours_used = 50
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True))
        assert isinstance(e, PaymentRequiredError) and (e.status, e.code) == (402, "free_sandbox_hours_used")
        assert e.hint and "(the 1st, UTC)" in e.hint

    def test_an_account_with_no_card_asks_for_it_unless_free_is_false(self, client: Make, fake: FakeRedu) -> None:
        fake.card = False
        c = client()
        e = raises(lambda: c.sandboxes.create("ubuntu-node"))
        assert e.code == "free_sandbox_mcp_only" and "free" not in creates(fake)[-1]
        assert c.sandboxes.create("ubuntu-node", free=False).id

    def test_it_never_has_no_end_at_its_create(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0  # the platform offers no end, and this account has a card
        fake.mcp_signed = True
        c = client()
        assert c.sandboxes.limits().no_end is True
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True, timeout_s=0))
        # its own refusal, about the sandbox, never no_end_needs_card: and sent as given, redu decides
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_options")
        assert "no end (timeout_s 0)" in e.message
        assert creates(fake)[-1] == {"template": "ubuntu-node", "timeout_s": 0, "free": True}
        # an account with no card leaving free out asks for its free sandbox: the same refusal
        fake.card = False
        e = raises(lambda: c.sandboxes.create("ubuntu-node", timeout_s=0))
        assert e.code == "free_sandbox_options" and creates(fake)[-1] == {"template": "ubuntu-node", "timeout_s": 0}
        free = c.sandboxes.limits().free_sandbox
        assert free is not None and free.sandbox_id is None  # nothing was made
        # where the platform does not offer no end at all, redu's validation answers first
        fake.max_lifetime_days = 30
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True, timeout_s=0))
        assert isinstance(e, BadRequestError) and e.code == "validation_error" and issue_path(e) == ["timeout_s"]

    def test_it_lives_at_most_30_days_whatever_the_account(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 365  # this account's paid sandboxes may live a year
        fake.mcp_signed = True
        c = client()
        lim = c.sandboxes.limits()
        assert lim.max_lifetime_s == 31536000 and lim.free_sandbox is not None and lim.free_sandbox.max_lifetime_s == 2592000
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True, timeout_s=2592001))
        assert isinstance(e, BadRequestError) and e.code == "validation_error" and issue_path(e) == ["timeout_s"]
        assert "2592000 (30 days) for the free sandbox" in e.message
        assert creates(fake)[-1]["timeout_s"] == 2592001  # the client never caps it itself
        s = c.sandboxes.create("ubuntu-node", free=True, timeout_s=2592000)
        assert s.raw["free"] is True and creates(fake)[-1]["timeout_s"] == 2592000
        assert c.sandboxes.create("ubuntu-node", free=False, timeout_s=31536000).id  # a paid one: the account's year

    def test_an_extend_of_it_never_takes_its_end_away_nor_passes_30_days(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 0  # no end on offer to this account with a card, and no platform cap
        s = fake.add_sandbox(free=True, vcpus=1, memory_mb=1024)
        before = s["expires_at"]
        c = client()
        e = raises(lambda: c.sandboxes.extend(s["id"], 0))
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_options")
        assert e.hint and "2592000" in e.hint
        assert fake.requests_to("POST", r"/extend$")[-1].body == {"timeout_s": 0}  # sent as given
        assert c.sandboxes.get(s["id"]).expires_at == before  # nothing changed
        e = raises(lambda: c.sandboxes.extend(s["id"], 2592001))
        assert isinstance(e, BadRequestError) and issue_path(e) == ["timeout_s"] and "for the free sandbox" in e.message
        # 30 days from now: cut at its create plus 30 days, which the platform's max_expires_at (none here) does not show
        x = c.sandboxes.extend(s["id"], 2592000)
        assert x.extended and x.capped and x.max_expires_at is None and x.expires_at is not None
        assert datetime.fromisoformat(x.expires_at) == datetime.fromisoformat(s["created_at"]) + timedelta(days=30)
        # the account's paid sandbox has no end for the asking: the rule is the free sandbox's own
        paid = fake.add_sandbox()
        assert c.sandboxes.extend(paid["id"], 0).expires_at is None

    def test_its_lifecycle_takes_no_max_spend_and_keeps_its_30_days(self, client: Make, fake: FakeRedu) -> None:
        fake.max_lifetime_days = 365
        s = fake.add_sandbox(free=True, vcpus=1, memory_mb=1024)
        c = client()
        e = raises(lambda: c.sandboxes.set_lifecycle(s["id"], max_spend=5))
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_options")
        assert "costs nothing" in e.message
        e = raises(lambda: c.sandboxes.set_lifecycle(s["id"], max_spend=None))  # nor removing one: it has none
        assert e.code == "free_sandbox_options" and fake.requests_to("PUT", r"/lifecycle$")[-1].body == {"max_spend": None}
        e = raises(lambda: c.sandboxes.set_lifecycle(s["id"], timeout_s=2592001))
        assert isinstance(e, BadRequestError) and "for the free sandbox" in e.message
        after = c.sandboxes.set_lifecycle(s["id"], idle_pause_s=300, timeout_s=7200)
        assert after.changed.idle_pause_s is not None and after.changed.idle_pause_s.to == 300
        assert after.changed.expires_at is not None and after.changed.expires_at.extended

    def test_it_keeps_its_size(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(free=True, vcpus=1, memory_mb=1024)
        c = client()
        e = raises(lambda: c.sandboxes.resize(s["id"], vcpus=2, memory_mb=2048))
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_size")
        assert e.hint and "paid" in e.hint
        got = c.sandboxes.get(s["id"])
        assert (got.vcpus, got.memory_mb) == (1, 1024)  # nothing changed

    def test_an_account_whose_setup_is_not_complete_has_none(self, client: Make, fake: FakeRedu) -> None:
        fake.free_refusal = ANSWERS["FREE_UNAVAILABLE"]
        fake.mcp_signed = True
        c = client()
        free = c.sandboxes.limits().free_sandbox
        assert free is not None and free.available is False and free.reason is not None
        assert (free.reason.code, free.reason.hint) == ("free_sandbox_unavailable", "Complete the account's setup, then try again.")
        e = raises(lambda: c.sandboxes.create("ubuntu-node", free=True))
        assert isinstance(e, PermissionDeniedError) and (e.status, e.code) == (403, "free_sandbox_unavailable")


# -- ended sandboxes: lost ----------------------------------------------------------------------------------------------


def test_a_sandbox_with_no_end_that_a_hardware_failure_ended_reads_lost(client: Make, fake: FakeRedu) -> None:
    assert "lost" in get_args(SandboxEndReason)
    lost = fake.add_ended(end_reason="lost")
    c = client()
    assert c.sandboxes.get_ended(lost["id"]).end_reason == "lost"
    assert [s.end_reason for s in c.sandboxes.list_ended().sandboxes] == ["lost"]
