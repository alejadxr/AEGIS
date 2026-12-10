"""Block expiry tests. Run: cd firewall-agent && python3 -m pytest tests -q"""
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import main  # noqa: E402

IP_TEMP = "192.0.2.10"
IP_PERM = "198.51.100.20"


class FakeIptables:
    """Stateful stand-in for `iptables`: a set of DROPped source IPs."""

    def __init__(self):
        self.rules: set[str] = set()
        self.fail_delete = False

    def __call__(self, *args, check=True, v6=False):
        out = ""
        rc = 0
        addr = args[3] if len(args) > 3 else ""
        if args[0] in ("-C", "-I", "-D") and (":" in addr) != v6:
            # Like the real tools: iptables rejects an IPv6 address and
            # ip6tables an IPv4 one ("host/network not found").
            if check:
                raise subprocess.CalledProcessError(2, args, stderr="host/network not found")
            return subprocess.CompletedProcess(args, 2, stdout="", stderr="host/network not found")
        if args[:3] == ("-L", "INPUT", "-n") and not v6:
            out = "\n".join(f"DROP all -- {ip} 0.0.0.0/0" for ip in sorted(self.rules) if ":" not in ip)
        elif args[:2] == ("-S", "INPUT") and v6:
            out = "\n".join(["-P INPUT ACCEPT"] + [f"-A INPUT -s {ip}/128 -j DROP"
                                                    for ip in sorted(self.rules) if ":" in ip])
        elif args[0] == "-C":
            # `iptables -C INPUT -s <ip> -j DROP`: exit 0 only for that exact rule.
            rc = 0 if (args[1] == "INPUT" and args[3] in self.rules) else 1
        elif args[0] == "-I" and args[1] == "INPUT":
            self.rules.add(args[3])
        elif args[0] == "-D":
            # FORWARD is not modelled: report "no such rule" so unblock_ip's
            # delete-until-failure loop terminates.
            if args[1] != "INPUT" or self.fail_delete or args[3] not in self.rules:
                rc = 1
            else:
                self.rules.discard(args[3])
        return subprocess.CompletedProcess(args, rc, stdout=out, stderr="")


@pytest.fixture
def env(monkeypatch, tmp_path):
    fake = FakeIptables()
    clock = {"t": 1_000_000.0}

    async def no_crawler(ip, text):
        return None

    monkeypatch.setattr(main, "_run_iptables", fake)
    monkeypatch.setattr(main, "_now_ts", lambda: clock["t"])
    monkeypatch.setattr(main, "_verify_crawler", no_crawler)
    monkeypatch.setattr(main, "BLOCKED_IPS_FILE", tmp_path / "blocked_ips.json")
    monkeypatch.setattr(main, "AEGIS_FIREWALL_SECRET", "")
    monkeypatch.setattr(main, "_PUBLIC_READ_PATHS", frozenset({"/blocked"}))
    main._block_expiry.clear()
    main._attackers.clear()
    client = TestClient(main.app, raise_server_exceptions=False)
    return client, fake, clock


def _block(client, ip, **extra):
    return client.post("/block", json={"ip": ip, "force": True, "reason": "test", **extra})


def test_duration_block_expires_but_permanent_does_not(env):
    client, fake, clock = env
    assert _block(client, IP_TEMP, duration=3600).status_code == 200
    assert _block(client, IP_PERM).status_code == 200
    assert set(client.get("/blocked").json()["blocked"]) == {IP_TEMP, IP_PERM}

    clock["t"] += 3601
    assert main.expire_blocks() == [IP_TEMP]
    assert fake.rules == {IP_PERM}
    assert client.get("/blocked").json()["blocked"] == [IP_PERM]


def test_not_expired_before_deadline(env):
    client, fake, clock = env
    _block(client, IP_TEMP, duration=3600)
    clock["t"] += 3599
    assert main.expire_blocks() == []
    assert IP_TEMP in fake.rules


def test_expired_entry_hidden_from_blocked_without_sweeper(env):
    client, fake, clock = env
    _block(client, IP_TEMP, duration=60)
    clock["t"] += 61
    # Sweeper never ran: the rule is still in iptables but must not be reported.
    assert IP_TEMP in fake.rules
    assert client.get("/blocked").json()["blocked"] == []


def test_negative_and_zero_duration_rejected(env):
    client, fake, _ = env
    assert _block(client, IP_TEMP, duration=-5).status_code == 400
    assert _block(client, IP_TEMP, duration=0).status_code == 400
    assert fake.rules == set()


def test_duration_is_capped(env):
    client, _, clock = env
    _block(client, IP_TEMP, duration=10 ** 12)
    assert main._block_expiry[IP_TEMP] == clock["t"] + main.MAX_BLOCK_DURATION


def test_temporary_request_does_not_downgrade_permanent(env):
    client, _, _ = env
    _block(client, IP_PERM)
    _block(client, IP_PERM, duration=60)
    assert IP_PERM not in main._block_expiry


def test_failed_unblock_keeps_record_and_retries(env):
    client, fake, clock = env
    _block(client, IP_TEMP, duration=60)
    clock["t"] += 61
    fake.fail_delete = True
    assert main.expire_blocks() == []
    assert IP_TEMP in main._block_expiry
    fake.fail_delete = False
    assert main.expire_blocks() == [IP_TEMP]
    assert fake.rules == set()


def test_delete_failure_returns_500(env):
    client, fake, _ = env
    _block(client, IP_TEMP)
    fake.fail_delete = True
    assert client.delete(f"/block/{IP_TEMP}").status_code == 500


def test_expiry_persisted_and_lapsed_block_not_restored(env):
    client, fake, clock = env
    _block(client, IP_TEMP, duration=100)
    _block(client, IP_PERM, duration=10_000)

    # Simulate restart: fresh memory, empty iptables, clock past the first expiry.
    main._block_expiry.clear()
    main._attackers.clear()
    fake.rules.clear()
    clock["t"] += 500
    main._restore_iptables_rules()

    assert fake.rules == {IP_PERM}
    assert IP_PERM in main._block_expiry and IP_TEMP not in main._block_expiry


def test_blocking_an_address_that_is_a_prefix_of_a_blocked_one_inserts_its_own_rule(env):
    """A substring test reported 203.0.113.4 as blocked because 203.0.113.40 was."""
    fw = main._run_iptables
    assert main.block_ip("203.0.113.40") is True
    assert main._ip_is_blocked("203.0.113.4") is False
    assert main.block_ip("203.0.113.4") is True
    assert fw.rules == {"203.0.113.40", "203.0.113.4"}
    assert main._ip_is_blocked("203.0.113.4") is True


def test_ipv6_block_goes_to_ip6tables_and_is_listed(env):
    """IPv6 blocks used to fail with a 500 (iptables rejects them) and never
    reached /blocked, which the sites read."""
    client, fake, _ = env
    r = client.post("/block", json={"ip": "2001:db8:5::7", "reason": "sql_injection", "force": True})
    assert r.status_code == 200, r.text
    assert "2001:db8:5::7" in fake.rules
    assert "2001:db8:5::7" in client.get("/blocked").json()["blocked"]
    # IPv4 keeps working exactly as before, side by side.
    assert client.post("/block", json={"ip": "203.0.113.70", "reason": "sql_injection",
                                       "force": True}).status_code == 200
    assert {"2001:db8:5::7", "203.0.113.70"} <= set(client.get("/blocked").json()["blocked"])
    assert client.delete("/block/2001:db8:5::7").status_code == 200
    assert "2001:db8:5::7" not in fake.rules
    assert "2001:db8:5::7" not in client.get("/blocked").json()["blocked"]


def test_ipv6_block_survives_restart_from_the_persistent_file(env):
    client, fake, _ = env
    client.post("/block", json={"ip": "2001:db8:5::8", "reason": "sql_injection", "force": True})
    fake.rules.clear()                      # reboot: kernel rules gone
    main._restore_iptables_rules()
    assert "2001:db8:5::8" in fake.rules


@pytest.mark.parametrize("ip", ["fd7a:115c:a1e0::5c35:1e14", "fd00::1", "fe80::1", "::1"])
def test_tailscale_ula_and_local_ipv6_are_never_blocked(env, ip):
    client, fake, _ = env
    r = client.post("/block", json={"ip": ip, "reason": "sql_injection", "force": True})
    assert r.status_code == 403 and ip not in fake.rules


def test_the_sites_own_ipv6_prefix_is_never_blocked(env, monkeypatch):
    """The LAN behind the gateway shares the router-assigned /64."""
    import ipaddress
    client, fake, _ = env
    monkeypatch.setattr(main, "_own_ipv6_networks",
                        lambda: (ipaddress.ip_network("2001:db8:a600::/64"),))
    r = client.post("/block", json={"ip": "2001:db8:a600::1234", "reason": "sql_injection", "force": True})
    assert r.status_code == 403 and "2001:db8:a600::1234" not in fake.rules
    # Outside the prefix it blocks normally.
    assert client.post("/block", json={"ip": "2001:db8:a601::1", "reason": "sql_injection",
                                       "force": True}).status_code == 200


def test_own_prefix_detection_reads_global_addresses_only(monkeypatch):
    import ipaddress
    out = ("2: eth0    inet6 2001:db8:a600:0:1:2:3:4/64 scope global dynamic noprefixroute\n"
           "3: tailscale0    inet6 fd7a:115c:a1e0::5c35:1e14/128 scope global\n"
           "4: wg0    inet6 2001:db8:77::9/128 scope global\n")
    monkeypatch.setattr(main.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=out, stderr=""))
    monkeypatch.setitem(main._own_v6_cache, "at", 0.0)
    nets = set(main._own_ipv6_networks())
    assert nets == {ipaddress.ip_network("2001:db8:a600::/64"), ipaddress.ip_network("2001:db8:77::/64")}
