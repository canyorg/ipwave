import json
import os
import stat

import pytest

from sysnet import ai, conns, geo, risk
from sysnet.sites import SiteMap

GOOD = {"summary": "Fine.", "problems": [{"id": "Weird Port!", "title": "t", "severity": 14, "why": "w", "evidence": "e",
                                          "fix": ["f"], "confidence": "low", "technique": "T1071", "verify": ["ss -tnp"]},
                                         {"id": "b", "title": "t2", "severity": 9, "why": "w", "evidence": "e", "fix": []}],
        "reviewed": [{"app": "brave", "destination": "Google, US", "verdict": "normal", "note": "ok"}]}


def claude(text, stop="end_turn"):
    return 200, json.dumps({"stop_reason": stop, "usage": {"input_tokens": 12, "output_tokens": 3}, "content": [{"type": "thinking", "thinking": "hm"},
                                                             {"type": "text", "text": text}]})


def openai(text, kind="output_text"):
    return 200, json.dumps({"output": [{"type": "reasoning"}, {"type": "message", "content": [
        {"type": kind, "text": text, "refusal": text}]}]})


@pytest.mark.parametrize("provider, reply", [("claude", claude), ("openai", openai)])
def test_question_and_answer(provider, reply):
    seen = []

    def send(host, path, headers, body):
        seen.append((host, path, headers, json.dumps(body)))
        return reply(json.dumps(GOOD))
    r = ai.ask(provider, "sk-1", "some-model", {"vpn": True}, "Turkish", send)
    host, path, headers, body = seen[0]
    assert host in ("api.anthropic.com", "api.openai.com") and headers["Authorization"] == "Bearer sk-1"
    assert "some-model" in body and "Turkish" in body and "sk-1" not in body and "{language}" not in body
    assert [p["severity"] for p in r["problems"]] == [10, 9] and r["problems"][0]["id"] == "weird-port-"
    assert r["problems"][0]["verify"] == ["ss -tnp"] and r["problems"][1]["verify"] == []
    assert r["reviewed"][0]["app"] == "brave" and r["tokens"] == ([12, 3] if provider == "claude" else [0, 0])


def test_schema_is_strict_everywhere():
    def walk(node):
        if node.get("type") == "object":
            assert node["additionalProperties"] is False and set(node["required"]) == set(node["properties"])
            for child in node["properties"].values():
                walk(child)
        elif node.get("type") == "array":
            walk(node["items"])
    walk(ai.SCHEMA)


def test_errors_are_clear_and_never_show_the_key():
    def failing(status, message):
        return lambda *a: (status, json.dumps({"error": {"message": message}}))
    with pytest.raises(ai.Failed) as e:
        ai.ask("claude", "sk-secret", "m", {}, "English", failing(401, "invalid sk-secret"))
    assert e.value.fatal and "sk-secret" not in str(e.value) and "401" in str(e.value)
    with pytest.raises(ai.Failed) as e:
        ai.ask("openai", "k", "m", {}, "English", failing(503, "busy"))
    assert not e.value.fatal
    for status, text in (claude("{\"summary\": \"cut o"), claude("", "refusal"), (200, "<html>"), (200, "[]"),
                         claude('{"summary": "x", "problems": [1]}')):
        with pytest.raises(ai.Failed):
            ai.ask("claude", "k", "m", {}, "English", lambda *a, s=status, t=text: (s, t))
    with pytest.raises(ai.Failed):
        ai.ask("openai", "k", "m", {}, "English", lambda *a: openai("no", "refusal"))
    for key in ("", "a b", "a\r\nX-Evil: 1"):
        with pytest.raises(ai.Failed):
            ai.ask("claude", key, "m", {}, "English", failing(200, ""))

    def broken(*a):
        raise OSError("timed out")
    with pytest.raises(ai.Failed):
        ai.ask("claude", "k", "m", {}, "English", broken)


def test_key_file_is_private(tmp_path):
    keys = ai.Keys(tmp_path)
    keys.tool = None
    keys.set("claude", " abc \n")
    keys.set("openai", "def")
    assert keys.get("claude") == "abc" and keys.get("openai") == "def"
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(keys.path).st_mode) == 0o600
    keys.set("claude", "")
    assert keys.get("claude") == "" and keys.get("openai") == "def"
    keys.set("openai", "")
    assert not keys.path.exists()


def test_keyring_is_preferred_and_a_broken_one_is_not_trusted(tmp_path):
    if os.name != "posix":
        return
    tool = tmp_path / "secret-tool"
    tool.write_text(f'#!/bin/sh\nfor p; do :; done\nf="{tmp_path}/ring-$p"\ncase $1 in\nstore) cat > "$f";;\n'
                    'lookup) [ -f "$f" ] && cat "$f";;\nclear) rm -f "$f";;\nesac\n')
    tool.chmod(0o755)
    keys = ai.Keys(tmp_path)
    keys.tool = str(tool)
    keys.set("claude", "abc")
    assert keys.get("claude") == "abc" and not keys.path.exists()
    keys.set("claude", "")
    assert keys.get("claude") == ""
    tool.write_text("#!/bin/sh\nexit 1\n")
    keys.set("claude", "xyz")
    assert keys.path.exists() and keys.get("claude") == "xyz"


SS = '''udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:* users:(("avahi-daemon",pid=1,fd=3))
tcp LISTEN 0 128 127.0.0.1:631 0.0.0.0:*
tcp LISTEN 0 128 [::1]:631 [::]:*
tcp LISTEN 0 128 *:22 *:*
tcp LISTEN 0 5 192.168.0.114%wlo1:8000 0.0.0.0:* users:(("python3",pid=9,fd=3))
'''


def test_open_ports_without_local_ones():
    ports = ai.listening(SS)
    assert [(p["port"], p["app"], p["on"]) for p in ports] == [
        (5353, "avahi-daemon", "all adapters"), (22, "system service", "all adapters"), (8000, "python3", "one adapter")]
    assert "192.168" not in json.dumps(ports)


def test_facts_hide_home_addresses(tmp_path, monkeypatch):
    flows = [conns.Flow("a", "TCP", "192.168.0.7", 445, 1, 1), conns.Flow("b", "TCP", "5.6.7.8", 443, 9e6, 1e6)]
    monkeypatch.setattr(conns.Connections, "sample", lambda *a: conns.Snapshot(flows, "187.1.1.1:443", True))
    monkeypatch.setattr(ai.time, "sleep", lambda s: None)
    lists = risk.Lists(tmp_path, get=lambda h, p: "5.6.7.8\t4\n" if "ipsum" in p else '{"cidr":"9.0.0.0/8"}')
    lists.refresh(wait=True)
    names = conns.Names(lambda ip: "", lambda ip, s: "", SiteMap(names=[]))
    journal = ai.Journal()
    journal.add(conns.Snapshot([conns.Flow("gone", "TCP", "9.9.9.9", 443, 0, 0)], "", True))      # seen earlier
    out = ai.connections(names, lists, geo.Countries(), journal, None, None)
    rows = [dict(zip(out["connection_columns"], r)) for r in out["connections"]]
    assert {(c["app"], c["risk"], c["ip"], c["country"]) for c in rows} == {
        ("b", 8, "5.6.7.8", "DE"), ("a", None, "home network", ""), ("gone", 10, "9.9.9.9", "US")}
    assert all(len(r) == len(ai.COLUMNS) for r in out["connections"])
    assert "187.1.1.1" not in json.dumps(out) and "192.168" not in json.dumps(out)


def test_live_system_facts():
    f = ai.system_facts()
    json.dumps(f)
    assert 0 <= f["disk_used_percent"] <= 100 and f["memory_gb"] > 0


def test_only_fitting_proposals_survive(monkeypatch):
    monkeypatch.setattr(ai, "LINUX", True)
    facts = {"connection_columns": ai.COLUMNS, "connections": [
        ["x", "bad.example, b.example", "", "PA", "5.6.7.8", 4444, "TCP", 9, "", 0, 0, 1, 1, 1],
        ["y", "Cloudflare", "Cloudflare", "US", "104.16.0.1", 443, "TCP", 1, "", 0, 0, 1, 1, 1]],
        "traffic_last_days": [{"ip": "9.8.7.6", "site": "old.example"}, {"ip": "home network", "site": "LAN"}],
        "blocked_now": [{"target": "blocked.example"}], "sysnet_settings": {"vpn_alert": False, "risk_alert": True},
        "system": {"firewall": ["firewalld"], "link": {"kind": "wifi", "powersave": True}}}

    def act(kind, target="", hours=0):
        return {"kind": kind, "target": target, "hours": hours, "reason": "r", "confidence": "high"}
    good = [act("block", "5.6.7.8", 24), act("block", "https://www.bad.example/", 0), act("block", "9.8.7.6", 99999),
            act("unblock", "blocked.example"), act("wifi_powersave_off"), act("vpn_alert_on")]
    bad = [act("block", "8.8.8.8"), act("block", "never-seen.example"), act("block", "0.0.0.0/0"), act("block", "home network"),
           act("block", "192.168.0.1"), act("block", "5.6.7.0/24"), act("block", "blocked.example"), act("unblock", "5.6.7.8"),
           act("firewall_on"), act("risk_alert_on"), act("rm -rf /", "x"), act("block", "5.6.7.8", 1)]
    out = ai.allowed_actions(good + bad, facts)
    assert [(a["kind"], a["target"], a["hours"]) for a in out] == [
        ("block", "5.6.7.8", 24), ("block", "bad.example", 0), ("block", "9.8.7.6", 8760),
        ("unblock", "blocked.example", 0), ("wifi_powersave_off", "", 0), ("vpn_alert_on", "", 0)]
    assert out[0]["risk"] == 9 and out[1]["done"] == ""
    assert ai.allowed_actions(good, {}) == []
