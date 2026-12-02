"""The routes and fields of the API of 21 Nov 2026, against the fake redu: a
running sandbox's egress change, volumes at create, a sandbox's own resize range, and the storage prices of templates
and snapshots. Every test that calls the API runs on the sync and on the async client (conftest.py ``client``)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List

import pytest

import redu_sandbox
from redu_sandbox import (
    BadRequestError, ConflictError, EgressChangeOutcomeUnknownError, EgressChanged, EgressPolicy, EgressRule,
    NotFoundError, PendingRequest, ReduError, SandboxResizeRange, SandboxVolume, ServerError, SnapshotPrice,
    VolumeAttachFailedError, VolumeInput, WaitTimeoutError,
)

from .fake_redu import ANSWERS, FakeRedu

Make = Callable[..., Any]
U = "11111111-1111-4111-8111-111111111111"


def raises(fn: Callable[[], Any]) -> ReduError:
    with pytest.raises(ReduError) as info:
        fn()
    return info.value


def last_body(fake: FakeRedu) -> Any:
    return fake.seen[-1].body


# -- change_egress ----------------------------------------------------------------------------------------------------


class TestChangeEgress:
    def test_200_put_as_given_no_idempotency_key_and_every_read_shows_the_new_rules(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.connections_closed = 3
        c = client().sandboxes.change_egress(s["id"], EgressPolicy("deny", [
            EgressRule("allow", hosts=["PyPI.org."], ports=["443"]), {"action": "allow", "cidrs": ["203.0.113.7"]},
        ]))
        sent = fake.seen[-1]
        assert (sent.method, sent.path) == ("PUT", f"/v1/sandboxes/{s['id']}/egress")
        assert "idempotency-key" not in sent.headers
        assert last_body(fake) == {"default_action": "deny", "rules": [
            {"action": "allow", "hosts": ["PyPI.org."], "ports": ["443"]}, {"action": "allow", "cidrs": ["203.0.113.7"]},
        ]}
        assert isinstance(c, EgressChanged) and (c.id, c.connections_closed) == (s["id"], 3)
        assert c.egress.default_action == "deny" and c.egress.updated_at
        assert [r.hosts or r.cidrs for r in c.egress.rules] == [["pypi.org"], ["203.0.113.7/32"]]
        assert c.egress.rules[0].ports == [443]
        got = client().sandboxes.get(s["id"]).egress
        assert got is not None and got.raw == c.egress.raw

    def test_a_dict_is_sent_as_it_is_allow_removes_every_rule_and_connections_closed_may_be_none(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(egress={"default_action": "deny", "rules": [{"action": "allow", "ports": [443]}], "updated_at": "2026-11-21T00:00:00Z"})
        fake.connections_closed = None
        c = client().sandboxes.change_egress(s["id"], {"default_action": "allow"})
        assert last_body(fake) == {"default_action": "allow"}
        assert (c.egress.default_action, c.egress.rules, c.connections_closed) == ("allow", [], None)

    def test_a_202_is_waited_on_through_sandbox_egress_rules_and_wait_false_hands_it_back(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        wf = f"sandbox-egress-rules-{s['id']}"
        assert redu_sandbox.request_kind_of(wf) == "change_egress"
        assert redu_sandbox.REQUEST_LIMIT_S["change_egress"] == 15 * 60
        fake.pending_reads["egress"] = 2
        c = client().sandboxes.change_egress(s["id"], EgressPolicy("deny"))
        assert c.egress.default_action == "deny"
        assert len(fake.requests_to("GET", rf"/requests/{wf}$")) == 3
        fake.pending_reads["egress"] = 1
        p = client().sandboxes.change_egress(s["id"], EgressPolicy("allow"), wait=False)
        assert isinstance(p, PendingRequest) and p.workflow_id == wf
        st = client().sandboxes.wait_for_request(wf)
        assert st.done and st.kind == "change_egress" and st.changed is not None and st.changed.egress.default_action == "allow"
        assert len(fake.requests_to("PUT", r"/egress$")) == 2

    def test_no_default_action_is_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        with pytest.raises(ValueError):
            client().sandboxes.change_egress(U, {"rules": []})
        with pytest.raises(TypeError):
            client().sandboxes.change_egress(U, "deny")
        assert fake.seen == []

    def test_the_routes_refusals_busy_unavailable_suspended_ending_not_found_each_sent_once(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["egress"] = 5
        client().sandboxes.change_egress(s["id"], EgressPolicy("deny"), wait=False)
        busy = raises(lambda: client().sandboxes.change_egress(s["id"], EgressPolicy("allow")))
        assert isinstance(busy, ConflictError) and busy.code == "egress_change_busy"
        assert f"sandbox-egress-rules-{s['id']}" in (busy.hint or "")
        fake.egress_change_offered = False
        off = raises(lambda: client().sandboxes.change_egress(fake.add_sandbox()["id"], EgressPolicy("deny")))
        assert isinstance(off, ConflictError) and (off.code, off.hint) == ("egress_change_unavailable", ANSWERS["EGRESS_CHANGE_UNAVAILABLE"]["hint"])
        fake.egress_change_offered = True
        sus = raises(lambda: client().sandboxes.change_egress(fake.add_sandbox(status="suspended")["id"], EgressPolicy("deny")))
        assert (sus.status, sus.code) == (409, "sandbox_suspended")
        ending = fake.add_sandbox()
        fake.rows[ending["id"]].deleting = True
        assert raises(lambda: client().sandboxes.change_egress(ending["id"], EgressPolicy("deny"))).code == "sandbox_ending"
        theirs = fake.add_sandbox("proj-b")
        assert isinstance(raises(lambda: client().sandboxes.change_egress(theirs["id"], EgressPolicy("deny"))), NotFoundError)
        assert len(fake.requests_to("PUT", r"/egress$")) == 6

    def test_a_policy_the_schema_refuses_is_400_validation_error_with_its_sentence(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        e = raises(lambda: client().sandboxes.change_egress(s["id"], {"default_action": "deny", "rules": [
            {"action": "allow", "hosts": ["a.example.com"], "cidrs": ["192.0.2.0/24"]}]}))
        assert isinstance(e, BadRequestError) and e.code == "validation_error" and "hosts or cidrs, not both" in e.message

    @pytest.mark.parametrize("name", ["EGRESS_CHANGE_UNSUPPORTED", "EGRESS_NOT_FILTERED", "SANDBOX_CHANGING", "EGRESS_REFUSED"])
    def test_the_changes_own_refusals_are_raised_as_they_are(self, client: Make, fake: FakeRedu, name: str) -> None:
        a = ANSWERS[name]
        fake.next_egress_failure = a
        e = raises(lambda: client().sandboxes.change_egress(fake.add_sandbox()["id"], EgressPolicy("deny")))
        assert (e.status, e.code, e.message, e.hint) == (a["status"], a["code"], a["message"], a["hint"])

    def test_502_outcome_unknown_is_redus_answer_raised_at_once_with_its_class_never_sent_again(self, client: Make, fake: FakeRedu) -> None:
        a = ANSWERS["EGRESS_OUTCOME_UNKNOWN"]
        assert a["code"] in redu_sandbox.SANDBOX_ANSWER_CODES
        s = fake.add_sandbox()
        fake.next_egress_failure = a
        e = raises(lambda: client().sandboxes.change_egress(s["id"], EgressPolicy("deny")))
        assert isinstance(e, EgressChangeOutcomeUnknownError) and isinstance(e, ServerError) and e.status == 502
        fake.next_egress_failure = a
        fake.pending_reads["egress"] = 1
        before = len(fake.requests_to("GET", r"/requests/"))
        e = raises(lambda: client().sandboxes.change_egress(s["id"], EgressPolicy("deny"), wait_timeout=2))
        assert isinstance(e, EgressChangeOutcomeUnknownError) and e.workflow_id == f"sandbox-egress-rules-{s['id']}"
        assert len(fake.requests_to("GET", r"/requests/")) - before == 2
        assert len(fake.requests_to("PUT", r"/egress$")) == 2

    def test_waiting_past_wait_timeout_says_not_to_change_them_again(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox()
        fake.pending_reads["egress"] = 100000
        e = raises(lambda: client(poll_interval=0.01).sandboxes.change_egress(s["id"], EgressPolicy("deny"), wait_timeout=0.05))
        assert isinstance(e, WaitTimeoutError) and "egress_change_busy" in (e.hint or "")


# -- volumes at create ------------------------------------------------------------------------------------------------


class TestVolumesAtCreate:
    def test_sent_as_given_and_read_back_mounted_where_asked_or_at_mnt_volumes(self, client: Make, fake: FakeRedu) -> None:
        assert redu_sandbox.SANDBOX_VOLUMES_MAX == 2
        a, b = fake.add_volume(), fake.add_volume()
        s = client().sandboxes.create("ubuntu-node", volumes=[VolumeInput(a["id"].upper(), mount_path="/work/", format=False), {"id": b["id"]}])
        assert last_body(fake) == {"template": "ubuntu-node", "volumes": [
            {"id": a["id"].upper(), "mount_path": "/work/", "format": False}, {"id": b["id"]}]}
        assert s.volumes == [SandboxVolume(a["id"], "/work", "attached"), SandboxVolume(b["id"], f"/mnt/volumes/{b['id']}", "attached")]
        assert client().sandboxes.get(s.id).volumes == s.volumes
        # deleted, the sandbox lets go of them: a new sandbox can attach them
        client().sandboxes.delete(s.id)
        again = client().sandboxes.create("ubuntu-node", volumes=[VolumeInput(a["id"])])
        assert again.volumes[0].volume_id == a["id"]

    def test_volumes_with_a_snapshot_or_a_single_volume_are_refused_before_sending(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        with pytest.raises(ValueError, match="cannot be given volumes"):
            client().sandboxes.create(snapshot=snap["id"], volumes=[VolumeInput(U)])
        with pytest.raises(TypeError, match="volumes is a list"):
            client().sandboxes.create("ubuntu-node", volumes=VolumeInput(U))
        assert fake.seen == []

    @pytest.mark.parametrize("which,message", [
        ("three", "At most 2 volumes"),
        ("none", "volumes lists at least one volume, or is left out"),
        ("etc", "mount_path must be outside the system's own directories (/proc, /sys, /dev, /run, /etc, /usr, /bin, /sbin, /lib, /lib64, /boot, /var, /tmp) and not /"),
        ("twice", "Each volume may be given once"),
        ("nested", "Two volumes cannot be mounted at the same place, or one inside the other"),
    ])
    def test_the_schemas_refusals(self, client: Make, fake: FakeRedu, which: str, message: str) -> None:
        ids = [fake.add_volume()["id"] for _ in range(3)]
        volumes: Dict[str, List[Dict[str, Any]]] = {
            "three": [{"id": i} for i in ids],
            "none": [],
            "etc": [{"id": ids[0], "mount_path": "/etc/app"}],
            "twice": [{"id": ids[0]}, {"id": ids[0].upper()}],
            "nested": [{"id": ids[0], "mount_path": "/data"}, {"id": ids[1], "mount_path": "/data/b"}],
        }
        e = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=volumes[which]))
        assert isinstance(e, BadRequestError) and (e.code, e.message) == ("validation_error", message)

    def test_the_volume_codes_are_raised_with_their_status_and_hint_each_create_sent_once(self, client: Make, fake: FakeRedu) -> None:
        cases = [
            (fake.add_volume("proj-b"), "VOLUME_NOT_FOUND"),
            (fake.add_volume(status="in-use"), "VOLUME_IN_USE"),
            (fake.add_volume(status="creating"), "VOLUME_NOT_AVAILABLE"),
            (fake.add_volume(encrypted=True), "VOLUME_UNSUPPORTED"),
        ]
        for vol, name in cases:
            a = ANSWERS[name]
            e = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=[{"id": vol["id"]}]))
            assert (e.status, e.code, e.hint) == (a["status"], a["code"], a["hint"])
        fake.template_volumes_max = 1
        two = [{"id": fake.add_volume()["id"]}, {"id": fake.add_volume()["id"]}]
        many = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=two))
        assert isinstance(many, BadRequestError) and many.code == "too_many_volumes"
        fake.template_volumes_max = 2
        fake.volumes_offered = False
        off = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=[{"id": fake.add_volume()["id"]}]))
        assert isinstance(off, ConflictError) and off.code == "volumes_unavailable"
        assert len(fake.requests_to("POST", r"^/v1/sandboxes$")) == 6
        assert fake.rows == {}

    def test_502_attach_failed_is_redus_answer_at_once_and_at_a_creates_end_with_no_sandbox_made(self, client: Make, fake: FakeRedu) -> None:
        assert "volume_attach_failed" in redu_sandbox.SANDBOX_ANSWER_CODES
        v = fake.add_volume()
        fake.volume_attach_fails = True
        e = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=[{"id": v["id"]}]))
        assert isinstance(e, VolumeAttachFailedError) and isinstance(e, ServerError) and e.status == 502
        fake.volume_attach_fails = True
        fake.pending_reads["create"] = 1
        before = len(fake.requests_to("GET", r"/requests/"))
        e = raises(lambda: client().sandboxes.create("ubuntu-node", volumes=[{"id": v["id"]}], wait_timeout=2))
        assert isinstance(e, VolumeAttachFailedError) and (e.workflow_id or "").startswith("sandbox-create-")
        assert len(fake.requests_to("GET", r"/requests/")) - before == 2
        assert fake.rows == {} and fake.volumes[v["id"]]["status"] == "available"

    def test_a_sandbox_with_volumes_snapshot_fork_and_suspend_are_409_sandbox_has_volumes_a_pause_is_fine(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node", volumes=[{"id": fake.add_volume()["id"]}])
        calls: List[Callable[[], Any]] = [
            lambda: client().sandboxes.take_snapshot(s.id), lambda: client().sandboxes.fork(s.id),
            lambda: client().sandboxes.suspend(s.id),
        ]
        for call in calls:
            e = raises(call)
            assert isinstance(e, ConflictError) and (e.code, e.hint) == ("sandbox_has_volumes", ANSWERS["SANDBOX_HAS_VOLUMES"]["hint"])
        assert client().sandboxes.pause(s.id).status == "paused"


# -- resize_range -----------------------------------------------------------------------------------------------------


class TestResizeRange:
    RANGE = {"min_vcpus": 1, "max_vcpus": 2, "min_memory_mb": 1024, "max_memory_mb": 2048, "memory_step_mb": 256}

    def test_a_sandboxs_own_range_is_read_and_a_resize_outside_it_is_400_out_of_range(self, client: Make, fake: FakeRedu) -> None:
        fake.resize_range = dict(self.RANGE)
        s = client().sandboxes.create("ubuntu-node")
        want = SandboxResizeRange(1, 2, 1024, 2048, 256)
        assert s.resize_range == want and client().sandboxes.get(s.id).resize_range == want
        for ask in ({"vcpus": 3}, {"memory_mb": 4096}, {"memory_mb": 1100}):
            e = raises(lambda: client().sandboxes.resize(s.id, **ask))
            assert isinstance(e, BadRequestError) and e.code == "resize_out_of_range"
        r = client().sandboxes.resize(s.id, vcpus=2, memory_mb=1280)
        assert r.resized_to is not None and (r.resized_to.vcpus, r.resized_to.memory_mb) == (2, 1280)
        assert r.resize_range == want

    def test_an_explicit_null_cannot_be_resized_is_none_and_raw_tells_it_from_absent(self, client: Make, fake: FakeRedu) -> None:
        s = fake.add_sandbox(resize_range=None)
        got = client().sandboxes.get(s["id"])
        assert got.resize_range is None
        assert "resize_range" in got.raw and got.raw["resize_range"] is None
        listed = next(x for x in client().sandboxes.list() if x.id == s["id"])
        assert listed.resize_range is None and "resize_range" in listed.raw

    def test_without_one_resize_range_is_none(self, client: Make, fake: FakeRedu) -> None:
        s = client().sandboxes.create("ubuntu-node")
        assert s.resize_range is None and "resize_range" not in s.raw


# -- the storage prices ------------------------------------------------------------------------------------------------


class TestStoragePrices:
    def test_each_templates_price_has_the_storage_rate_and_an_hour_and_a_month_paused_or_suspended(self, client: Make, fake: FakeRedu) -> None:
        fake.spend_caps = True
        price = client().sandboxes.templates()[0].price
        assert price is not None
        # a 1024 MB sandbox paused or suspended: 1 GB at GBP 0.07 per GB-month, a month of 730 hours
        assert (price.storage_per_gb_month, price.paused_or_suspended_per_hour, price.paused_or_suspended_per_month) == (0.07, 0.000095, 0.07)
        r = client().sandboxes.resize(fake.add_sandbox(vcpus=1, memory_mb=1024)["id"], memory_mb=2048)
        assert r.price is not None and (r.price.paused_or_suspended_per_hour, r.price.paused_or_suspended_per_month) == (0.000191, 0.14)

    def test_a_snapshots_price_taken_listed_and_read_none_while_the_size_is_not_known(self, client: Make, fake: FakeRedu) -> None:
        fake.spend_caps = True
        s = fake.add_sandbox()
        taken = client().sandboxes.take_snapshot(s["id"])
        want = SnapshotPrice("GBP", 0.07, 0.0175)  # 256 MiB for a month
        assert taken.price == want
        assert client().sandboxes.get_snapshot(taken.id).price == want
        unknown = fake.add_snapshot(size_bytes=None)
        listed = {x.id: x for x in client().sandboxes.list_snapshots()}
        assert listed[taken.id].price == want
        p = listed[unknown["id"]].price
        assert p is not None and p.per_month is None

    def test_an_api_without_them_no_price_on_a_snapshot_and_none_for_the_new_template_fields(self, client: Make, fake: FakeRedu) -> None:
        snap = fake.add_snapshot()
        assert client().sandboxes.get_snapshot(snap["id"]).price is None
        old = redu_sandbox.SandboxPrice.from_dict({"currency": "GBP", "idle_per_hour": 0.006})
        assert (old.storage_per_gb_month, old.paused_or_suspended_per_hour, old.paused_or_suspended_per_month) == (None, None, None)


def test_every_new_code_is_one_of_redus_own_answers() -> None:
    for code in ("egress_change_unavailable", "egress_change_unsupported", "egress_not_filtered", "sandbox_changing",
                 "egress_change_busy", "egress_rules_refused", "egress_change_outcome_unknown", "volume_not_found",
                 "volume_in_use", "volume_not_available", "volume_unsupported", "too_many_volumes", "volumes_unavailable",
                 "volume_attach_failed", "sandbox_has_volumes"):
        assert code in redu_sandbox.SANDBOX_ANSWER_CODES, code
