"""The FortiGate connector: where to block, and nothing to poll."""

from __future__ import annotations

import httpx
import pytest
from app.connectors.base import Capability
from app.connectors.fortigate import FortiGateConnector

URL = "https://fw.example.com:8443/api/v2/cmdb/firewall/addrgrp/blocked%20hosts"


def _connector(**overrides) -> FortiGateConnector:
    return FortiGateConnector(**({"host": "https://fw.example.com:8443/", "api_token": "t", "address_group": "blocked hosts"} | overrides))


@pytest.mark.asyncio
async def test_it_only_responds():
    assert Capability.BLOCK_IP in FortiGateConnector.capabilities()
    assert Capability.PULL_ALERTS not in FortiGateConnector.capabilities()
    assert await _connector().fetch_alerts() == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "error"),
    [(200, None), (401, "refused the token"), (403, "refused the token"), (404, "'blocked hosts' does not exist"), (500, "status 500")],
)
async def test_the_connection_test_says_what_is_wrong(respx_mock, status, error):
    route = respx_mock.get(URL, params={"vdom": "root"}).mock(return_value=httpx.Response(status, json={}))
    result = await _connector(vdom="").test_connection()
    assert route.calls.last.request.headers["Authorization"] == "Bearer t"
    assert result["success"] is (error is None)
    assert error is None or error in result["error"]


@pytest.mark.asyncio
async def test_an_unreachable_firewall_is_a_result_not_a_crash(respx_mock):
    respx_mock.get(URL).mock(side_effect=httpx.ConnectError("no route"))
    assert "network error" in (await _connector().test_connection())["error"]
