"""The simulated FortiGate, driven by the client that will drive a real one."""

from __future__ import annotations

import datetime as dt
import http.client
import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

_spec = importlib.util.spec_from_file_location("fortigate_sim", Path(__file__).resolve().parents[1] / "scripts" / "fortigate_sim.py")
assert _spec and _spec.loader
fortigate_sim = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fortigate_sim)

ADDRESSES = "/api/v2/cmdb/firewall/address/"
GROUP = "/api/v2/cmdb/firewall/addrgrp/aisoc-blocked"


@pytest.fixture
def ask():
    server = ThreadingHTTPServer(("127.0.0.1", 0), fortigate_sim.handler_for(fortigate_sim.Firewall("aisoc-blocked"), "token"))
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def call(method: str, path: str, body: dict | None = None, token: str = "token") -> tuple[int, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        connection.request(method, path, json.dumps(body) if body else None, {"Authorization": f"Bearer {token}"})
        response = connection.getresponse()
        return response.status, json.loads(response.read())

    yield call
    server.shutdown()
    server.server_close()


def _verdict(ask, source: str) -> str:
    return ask("GET", f"/sim/verdict?src={source}")[1]["verdict"]


def test_only_the_address_in_the_group_is_dropped(ask) -> None:
    assert _verdict(ask, "203.0.113.9") == "accept"
    assert ask("POST", ADDRESSES, {"name": "aisoc-203.0.113.9", "subnet": "203.0.113.9 255.255.255.255"})[0] == 200
    assert ask("PUT", GROUP, {"member": [{"name": "aisoc-none"}, {"name": "aisoc-203.0.113.9"}]})[0] == 200
    assert (_verdict(ask, "203.0.113.9"), _verdict(ask, "203.0.113.10")) == ("deny", "accept")


def test_it_refuses_what_fortios_refuses(ask) -> None:
    assert ask("GET", GROUP, token="wrong")[0] == 401
    assert ask("GET", "/api/v2/cmdb/firewall/policy")[0] == 403
    assert ask("GET", GROUP + "-typo")[0] == 404
    assert ask("PUT", GROUP, {"member": []})[0] == 500
    assert ask("PUT", GROUP, {"member": [{"name": "nobody-made-this"}]})[0] == 500


@pytest.mark.parametrize("kind", sorted(fortigate_sim.LOGS))
def test_a_log_line_has_what_wazuh_decodes_and_carries_the_address(kind: str) -> None:
    line = fortigate_sim.log_line(kind, "203.0.113.9", dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=dt.UTC))
    assert line.startswith('<189>date=2026-01-02 time=03:04:05 devname="FGT-SIM" devid="FGT60F0000000000"')
    assert "ip=203.0.113.9" in line and "{" not in line
