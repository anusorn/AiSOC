"""Blocking an address through Wazuh's active response."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from app.clients import wazuh_client
from app.clients.wazuh_client import WazuhClient, WazuhError
from app.executors.network import BlockIPExecutor, read_back_blocked_ip
from app.models.action import ActionRequest, ActionStatus, ActionType
from app.services.credential_resolver import resolve_params

MANAGER = "https://wazuh.manager:55000"
INDEXER = "https://wazuh.indexer:9200"
ADDRESS = "203.0.113.9"

AGENTS = [
    {"id": "001", "name": "web", "ip": "192.168.1.10", "status": "active", "os": {"platform": "ubuntu"}},
    {"id": "002", "name": "db", "ip": "192.168.1.11", "status": "active", "os": {"platform": "debian"}},
    {"id": "003", "name": "pc", "ip": "192.168.1.12", "status": "active", "os": {"platform": "windows"}},
    {"id": "004", "name": "old", "ip": "192.168.1.13", "status": "disconnected", "os": {"platform": "ubuntu"}},
]


@pytest.fixture(autouse=True)
def _no_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wazuh_client, "CONFIRM_SECONDS", 0.05)
    monkeypatch.setattr(wazuh_client, "_CONFIRM_INTERVAL", 0.01)


def _client(**overrides: str) -> WazuhClient:
    settings = {"block_command": "firewall-drop600", "indexer_url": INDEXER, "indexer_username": "r", "indexer_password": "r"}
    return WazuhClient(MANAGER, "aisoc", "secret", **(settings | overrides))


def _records(script_lines: dict[str, tuple[str, ...]], *, minutes_ago: float = 0) -> Callable[[httpx.Request], httpx.Response]:
    """An indexer holding, per agent, the rules its firewall script's log lines matched."""
    at = (datetime.now(UTC) - timedelta(minutes=minutes_ago)).isoformat()

    def search(request: httpx.Request) -> httpx.Response:
        filters = json.loads(request.content)["query"]["bool"]["filter"]
        rules: set[str] = set()
        since = ""
        for item in filters:
            wanted = item.get("term", {}).get("rule.id") or item.get("terms", {}).get("rule.id") or []
            rules |= {wanted} if isinstance(wanted, str) else set(wanted)
            since = item.get("range", {}).get("timestamp", {}).get("gte", since)
        hits = [
            {"_source": {"agent": {"id": agent}, "rule": {"id": rule}, "timestamp": at}}
            for agent, matched in script_lines.items()
            for rule in matched
            if rule in rules and datetime.fromisoformat(at) >= datetime.fromisoformat(since)
        ]
        return httpx.Response(200, json={"hits": {"hits": hits}})

    return search


WORKED = ("651", "119001", "119002")
#: What a host with no iptables logs: Wazuh's own rule still says "Host Blocked".
NO_IPTABLES = ("651", "119001", "119003")
IPTABLES_ERROR = ("651", "119001", "119003", "119002")


def _manager(
    agents: list[dict] | None = None, logged: dict[str, tuple[str, ...]] | None = None, minutes_ago: float = 0
) -> dict[str, respx.Route]:
    agents = AGENTS if agents is None else agents
    respx.post(f"{MANAGER}/security/user/authenticate").respond(200, json={"data": {"token": "t"}})
    respx.get(f"{MANAGER}/agents").respond(200, json={"data": {"affected_items": agents, "total_affected_items": len(agents)}})

    def send(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"affected_items": request.url.params["agents_list"].split(",")}})

    logged = {"001": WORKED, "002": WORKED} if logged is None else logged
    return {
        "block": respx.put(f"{MANAGER}/active-response").mock(side_effect=send),
        "search": respx.post(url__startswith=INDEXER).mock(side_effect=_records(logged, minutes_ago=minutes_ago)),
    }


@pytest.mark.asyncio
@respx.mock
async def test_it_blocks_on_active_linux_agents_and_names_the_rest() -> None:
    routes = _manager(logged={"001": WORKED})
    result = await _client().block_ip(ADDRESS)

    request = routes["block"].calls.last.request
    assert request.url.params["agents_list"] == "001,002"
    assert json.loads(request.content) == {"command": "firewall-drop600", "arguments": [], "alert": {"data": {"srcip": ADDRESS}}}
    assert (result["confirmed_on"], result["unconfirmed_on"], result["not_covered"]) == (["web"], ["db"], ["old", "pc"])
    assert "blocked on web" in result["summary"] and "10 minutes" in result["summary"]


@pytest.mark.asyncio
@respx.mock
async def test_sent_but_unconfirmed_is_not_reported_as_blocked() -> None:
    _manager(logged={"001": ("651",), "002": ("651",)})
    result = await _client().block_ip(ADDRESS)
    assert result["confirmed_on"] == []
    assert result["summary"].startswith(f"Block of {ADDRESS} sent.")


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("lines", [NO_IPTABLES, IPTABLES_ERROR])
async def test_a_host_whose_firewall_did_not_change_is_reported_as_failed(lines: tuple[str, ...]) -> None:
    _manager(logged={"001": WORKED, "002": lines})
    result = await _client().block_ip(ADDRESS)
    assert (result["confirmed_on"], result["failed_on"], result["unconfirmed_on"]) == (["web"], ["db"], [])
    assert "FAILED on db" in result["summary"]


@pytest.mark.asyncio
@respx.mock
async def test_a_block_that_failed_everywhere_is_an_error() -> None:
    _manager(logged={"001": NO_IPTABLES, "002": NO_IPTABLES})
    with pytest.raises(WazuhError, match="could not be changed on db, web"):
        await _client().block_ip(ADDRESS)


@pytest.mark.asyncio
@respx.mock
async def test_a_repeat_counts_the_block_already_in_force_until_it_expires() -> None:
    _manager(logged={"001": WORKED, "002": WORKED}, minutes_ago=5)
    assert (await _client().block_ip(ADDRESS))["confirmed_on"] == ["db", "web"]
    respx.reset()
    _manager(logged={"001": WORKED, "002": WORKED}, minutes_ago=11)
    assert (await _client().block_ip(ADDRESS))["confirmed_on"] == []


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize("address", ["127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "10.0.0.0/8", "not-an-ip"])  # noqa: S104
async def test_addresses_no_host_should_drop_are_refused_before_any_call(address: str) -> None:
    with pytest.raises(WazuhError):
        await _client().block_ip(address)


@pytest.mark.asyncio
@respx.mock
async def test_a_protected_host_is_never_blocked() -> None:
    routes = _manager()
    with pytest.raises(WazuhError, match="agent 'web'"):
        await _client().block_ip("192.168.1.10")
    assert not routes["block"].called


@pytest.mark.asyncio
@respx.mock
async def test_nowhere_to_block_is_an_error() -> None:
    _manager(agents=AGENTS[2:])
    with pytest.raises(WazuhError, match="no active Linux agent"):
        await _client().block_ip(ADDRESS)


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["firewall-drop", "firewall-drop0", "restart-wazuh0"])
async def test_a_block_that_would_never_end_is_refused(command: str) -> None:
    with pytest.raises(WazuhError, match="no timeout"):
        await _client(block_command=command).block_ip(ADDRESS)


@pytest.mark.asyncio
@respx.mock
async def test_a_saved_connector_reaches_the_executor() -> None:
    """The names the connector saves, through the resolver, to a call on the manager."""
    routes = _manager()
    saved = {
        "manager_url": MANAGER, "manager_username": "aisoc", "manager_password": "secret",
        "indexer_url": INDEXER, "username": "r", "password": "r",
    }  # fmt: skip
    parameters = resolve_params("wazuh", saved)
    request = ActionRequest(
        incident_id="00000000-0000-0000-0000-000000000001",
        tenant_id="00000000-0000-0000-0000-000000000002",
        action_type=ActionType.BLOCK_IP,
        target=ADDRESS,
        rationale="test",
        parameters=parameters,
    )
    result = await BlockIPExecutor().execute(request)
    assert result.status == ActionStatus.COMPLETED, result.error
    assert json.loads(routes["block"].calls.last.request.content)["command"] == "firewall-drop3600"
    assert await read_back_blocked_ip(ADDRESS, parameters) is True
    assert await BlockIPExecutor().rollback(result) is False
