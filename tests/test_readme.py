"""Every ```python block of README.md, compiled and then run in order in one namespace, against the fake redu served on
a local port with REDU_API_KEY and REDU_API_BASE pointing at it. This also takes the client's real network path (a
socket, not a mock transport)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

import pytest

from .fake_redu import KEY_OK, FakeRedu

README = Path(__file__).resolve().parent.parent / "README.md"


def python_blocks() -> List[str]:
    return re.findall(r"^```python\n(.*?)^```", README.read_text(encoding="utf-8"), re.S | re.M)


def test_the_readme_has_python_examples() -> None:
    # a known positive: a pattern that matched nothing would make the test below pass on no examples
    assert len(python_blocks()) >= 8


def test_every_readme_block_compiles() -> None:
    for i, block in enumerate(python_blocks()):
        compile(block, f"README.md block {i}", "exec")


def test_every_readme_block_runs_against_the_fake(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    fake = FakeRedu()
    # every sandbox's connection log starts with a connection, a record that is not one, and a denial
    fake.egress_seed = [
        {"type": "connect", "host": "pypi.org", "claimed_host": None, "address": "198.51.100.7", "requested_address": None,
         "port": 443, "protocol": "tls"},
        "other",
        {"type": "denied", "connect_seq": 1, "rule": "default"},
    ]
    # and its audit log with the records every SDK checks (tests/fixtures/audit-chain.json)
    fake.audit_seed = json.loads((Path(__file__).resolve().parent / "fixtures" / "audit-chain.json").read_text(encoding="utf-8"))["records"]
    # the volume the create example attaches
    fake.add_volume(id="5f0c6a7e-1b2d-4c3e-8f40-0123456789ab")
    # the API of 27 Nov 2026: the platform offers sessions through its websocket (terminals, SSH), a build is done once
    # it is read, and one sandbox of the account has ended
    fake.streams = True
    fake.build_finishes_on_read = True
    fake.add_ended(end_reason="expired")
    # 1 Dec 2026: the platform offers sandboxes with no end, to this account with a card
    fake.max_lifetime_days = 0
    secret_value = "sk-readme-0123456789-never-printed"
    with fake.serve() as url:
        monkeypatch.setenv("REDU_API_KEY", KEY_OK)
        monkeypatch.setenv("REDU_API_BASE", url)
        monkeypatch.setenv("OPENAI_API_KEY", secret_value)
        ns: Dict[str, Any] = {"__name__": "readme"}
        for i, block in enumerate(python_blocks()):
            exec(compile(block, f"README.md block {i}", "exec"), ns)
    out = capsys.readouterr().out
    assert "ran: node -v" in out  # the quick start's command ran
    assert "https://" in out  # a public name and a terminal url were printed
    assert "404 No such sandbox in your account." in out
    assert "sandbox_not_found" in out
    paths = {(r.method, re.sub(r"[0-9a-f-]{36}", "{id}", r.path)) for r in fake.seen}
    assert {
        ("POST", "/v1/sandboxes"), ("POST", "/v1/sandboxes/{id}/exec"), ("DELETE", "/v1/sandboxes/{id}"),
        ("POST", "/v1/sandboxes/{id}/dns"), ("POST", "/v1/sandboxes/{id}/terminal"), ("DELETE", "/v1/sandboxes/{id}/terminal"),
        ("GET", "/v1/sandboxes/{id}"), ("POST", "/v1/sandboxes/{id}/extend"), ("POST", "/v1/sandboxes/{id}/pause"),
        ("POST", "/v1/sandboxes/{id}/suspend"), ("POST", "/v1/sandboxes/{id}/resume"), ("PUT", "/v1/sandboxes/{id}/files"),
        ("GET", "/v1/sandboxes/{id}/files"), ("POST", "/v1/sandboxes/{id}/commands"),
        ("GET", "/v1/sandboxes/{id}/commands/{id}"), ("DELETE", "/v1/sandboxes/{id}/commands/{id}"),
        ("POST", "/v1/sandboxes/{id}/snapshots"), ("GET", "/v1/sandboxes/snapshots"), ("DELETE", "/v1/sandboxes/snapshots/{id}"),
        ("POST", "/v1/sandboxes/{id}/fork"), ("GET", "/v1/sandboxes/{id}/egress/log"),
    } <= paths
    assert "running disk" in out  # the resume came back from disk
    assert "ran: npm run build" in out  # the background command's output was followed
    assert any(r.method == "DELETE" and re.match(r"^/v1/sandboxes/[0-9a-f-]{36}/dns/\d+$", r.path) for r in fake.seen)
    # the egress policy was sent and read back normalized, a sandbox started from the snapshot, a fork was made,
    # and the connection log was followed to its end
    creates = [r.body for r in fake.requests_to("POST", r"^/v1/sandboxes$")]
    assert any(isinstance(b, dict) and b.get("egress", {}).get("default_action") == "deny" for b in creates)
    assert any(isinstance(b, dict) and "snapshot" in b and "template" not in b for b in creates)
    assert "SandboxEgress(default_action='deny'" in out
    assert "before-upgrade" in out and "True" in out
    assert "1 pypi.org 443" in out and "3 denied by rule default" in out
    # the API of 21 Nov 2026: a sized create, a resize, and the audit log read and checked
    assert any(isinstance(b, dict) and b.get("vcpus") == 2 and b.get("disk_gb") == 8 for b in creates)
    assert "2 2048 8" in out
    assert "resized SandboxSize(vcpus=1, memory_mb=1024) SandboxSize(vcpus=2, memory_mb=2048)" in out
    assert "chain True 8 None" in out and "whole log 9 True" in out
    assert {("POST", "/v1/sandboxes/{id}/resize"), ("GET", "/v1/sandboxes/{id}/audit")} <= paths
    # the API of 21 Nov 2026: a create with a volume, and a change of a running sandbox's egress rules
    assert any(isinstance(b, dict) and b.get("volumes") == [{"id": "5f0c6a7e-1b2d-4c3e-8f40-0123456789ab", "mount_path": "/work", "format": False}] for b in creates)
    assert "SandboxVolume(volume_id='5f0c6a7e-1b2d-4c3e-8f40-0123456789ab', mount_path='/work', status='attached')" in out
    changes = fake.requests_to("PUT", r"/egress$")
    assert len(changes) == 1 and changes[0].body["rules"][0]["hosts"] == ["pypi.org", "files.pythonhosted.org"]
    # the API of 27 Nov 2026: the terminal over the websocket, the lifecycle, the limits and ended sandboxes, a template
    # built and used, secrets (whose value is never printed) and SSH
    assert "wss://streams.example.test/v1/sessions/" in out and "fake.terminal.v1" in out
    assert "\nnone ended\n" in out  # no web terminal ran, and the websocket one was ended
    assert "lifecycle IdlePauseChange(from_=None, to=300) MaxSpendChange(from_=None, to=5)" in out
    assert re.search(r"\n\d+ \d+ 10\n", out)  # the vCPUs left, the sandboxes counted, the snapshot limit
    assert " expired 0.01\n" in out
    assert "built my-python" in out
    assert "[SecretView(name='OPENAI_API_KEY', hosts=['api.openai.com'])]" in out and secret_value not in out
    sent = [s for b in (r.body for r in fake.requests_to("POST", r"^/v1/sandboxes$")) if isinstance(b, dict) for s in b.get("secrets", [])]
    assert sent == [{"name": "OPENAI_API_KEY", "value": secret_value, "hosts": ["api.openai.com"]}]
    assert "\nrunning ['" in out and "ssh session wss://" in out
    assert {
        ("GET", "/v1/sandboxes/{id}/lifecycle"), ("PUT", "/v1/sandboxes/{id}/lifecycle"), ("GET", "/v1/sandboxes/limits"),
        ("GET", "/v1/sandboxes"), ("POST", "/v1/sandboxes/templates/builds"), ("GET", "/v1/sandboxes/templates/builds/{id}"),
        ("DELETE", "/v1/sandboxes/templates/{id}"), ("PUT", "/v1/sandboxes/{id}/secrets"), ("DELETE", "/v1/sandboxes/{id}/secrets"),
        ("POST", "/v1/sandboxes/{id}/ssh/keys"), ("POST", "/v1/sandboxes/{id}/ssh"), ("DELETE", "/v1/sandboxes/{id}/ssh/keys"),
    } <= paths
    assert fake.requests_to("GET", r"^/v1/sandboxes$")[-1].query.get("state") == "ended"
    # 1 Dec 2026: a sandbox with no end was made, read as one, and deleted; the free sandbox's hours were read
    assert any(isinstance(b, dict) and b.get("timeout_s") == 0 for b in creates)
    assert "\nno end None None\n" in out
    assert "\nfree sandbox True 0.0 50.0 " in out
    # the free sandbox's own longest life: 30 days, though this account's other sandboxes may have no end
    assert "\nhours a month 50 longest life 2592000\n" in out
