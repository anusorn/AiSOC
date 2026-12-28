"""
Wazuh active-response client: block an IP on the hosts Wazuh protects.

Wazuh does not sit in the network path. A block is a firewall rule each
*agent* adds on its own host, so it covers enrolled Linux machines and nothing
else; traffic that only crosses a firewall has to be blocked there.

Credentials expected in ``ActionRequest.parameters``:

* ``wazuh_manager_url``, ``wazuh_manager_username``, ``wazuh_manager_password``
  — the manager API (port 55000), as a user allowed ``agent:read`` and
  ``active-response:command`` only.
* ``wazuh_block_command`` — the active response's name in the manager's
  ``ar.conf``: the command followed by its timeout in seconds. Default
  ``firewall-drop3600``, one hour.
* ``wazuh_indexer_url``, ``wazuh_indexer_username``,
  ``wazuh_indexer_password``, ``wazuh_index_pattern`` (opt) — to read the
  agents' confirmation back. The same read-only account the connector polls
  with.

``PUT /active-response`` answers "sent", which is not "blocked". Nor is Wazuh's
own rule 651, "Host Blocked by firewall-drop Active Response": an agent logs
that line as its firewall script starts, and it appears on a host with no
iptables at all. The lines that say how it went need the rules in
``infra/compose/wazuh/setup/aisoc_rules.xml``. A block is confirmed when the
script changed the firewall for this address and finished with no error; on a
manager without those rules every block stays unconfirmed.

There is no unblock. The manager API can only start a response; the agent
undoes it when the timeout passes. A command without a timeout would therefore
block for ever, and is refused.

``AISOC_WAZUH_CA_FILE`` adds a private CA, as it does for the connector.
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import ssl
import time
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

DEFAULT_BLOCK_COMMAND = "firewall-drop3600"
#: From ``infra/compose/wazuh/setup/aisoc_rules.xml``.
_CHANGING_RULE_ID = "119001"
_FINISHED_RULE_ID = "119002"
_FAILED_RULE_ID = "119003"
#: "Finished" and "failed" name no address, so they count for a block when the
#: same agent logged them this close to it. An unrelated failure in that time
#: hides a good block, which is the harmless way to be wrong.
_SAME_RUN = timedelta(seconds=10)
#: How long to wait for the agents' confirmation. The API service gives an
#: approval 30 seconds, and an answer that arrives later is worth less than
#: "sent, not confirmed yet" now.
CONFIRM_SECONDS = 20.0
_CONFIRM_INTERVAL = 2.0


class WazuhError(RuntimeError):
    """The block was not sent, with a reason an operator can act on."""


def _tls(verify_tls: bool) -> bool | ssl.SSLContext:
    if not verify_tls:
        return False
    ca_file = os.getenv("AISOC_WAZUH_CA_FILE", "").strip()
    if not ca_file:
        return True
    context = httpx.create_ssl_context(verify=True)
    try:
        context.load_verify_locations(cafile=ca_file)
    except OSError as exc:  # ssl.SSLError is an OSError
        logger.warning("wazuh.ca_file_unreadable", path=ca_file, error=str(exc))
        return True
    return context


def _blockable(ip: str) -> str:
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        raise WazuhError(f"'{ip}' is not a single IP address") from None
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
        raise WazuhError(f"{address} is not an address a host firewall should drop")
    return str(address)


class WazuhClient:
    def __init__(
        self,
        manager_url: str,
        username: str,
        password: str,
        *,
        block_command: str = DEFAULT_BLOCK_COMMAND,
        indexer_url: str = "",
        indexer_username: str = "",
        indexer_password: str = "",
        index_pattern: str = "wazuh-alerts-*",
        verify_tls: bool = True,
    ) -> None:
        self._manager = manager_url.rstrip("/")
        self._auth = (username, password)
        self._command = block_command
        self._indexer = indexer_url.rstrip("/")
        self._indexer_auth = (indexer_username, indexer_password)
        self._index_pattern = index_pattern
        self._verify = _tls(verify_tls)

    def _timeout_seconds(self) -> int:
        match = re.fullmatch(r"firewall-drop(\d+)", self._command)
        if match is None or int(match[1]) == 0:
            raise WazuhError(f"the block command '{self._command}' has no timeout, and Wazuh cannot lift a block that has none")
        return int(match[1])

    async def _agents(self, client: httpx.AsyncClient, headers: dict[str, str]) -> list[dict[str, Any]]:
        agents: list[dict[str, Any]] = []
        while True:
            response = await client.get(
                f"{self._manager}/agents",
                headers=headers,
                params={"q": "id!=000", "select": "id,name,ip,status,os.platform", "limit": 500, "offset": len(agents)},
            )
            response.raise_for_status()
            data = response.json()["data"]
            page = data["affected_items"]
            agents += page
            if not page or len(agents) >= data["total_affected_items"]:
                return agents

    async def block_ip(self, ip: str) -> dict[str, Any]:
        """Block ``ip`` on every active Linux agent and wait for them to confirm."""
        ip = _blockable(ip)
        seconds = self._timeout_seconds()
        async with httpx.AsyncClient(timeout=10.0, verify=self._verify) as client:
            login = await client.post(f"{self._manager}/security/user/authenticate", auth=self._auth)
            if login.status_code in (401, 403):
                raise WazuhError("the Wazuh manager refused the response account's password")
            login.raise_for_status()
            headers = {"Authorization": f"Bearer {login.json()['data']['token']}"}

            agents = await self._agents(client, headers)
            own = next((agent for agent in agents if agent.get("ip") == ip), None)
            if own is not None:
                raise WazuhError(f"{ip} is the Wazuh agent '{own['name']}'; blocking it would cut off a protected host")
            active = {agent["id"]: agent["name"] for agent in agents if agent.get("status") == "active" and self._linux(agent)}
            skipped = [agent["name"] for agent in agents if agent["id"] not in active]
            if not active:
                raise WazuhError("no active Linux agent is connected to Wazuh, so there is nowhere to block the address")

            started = datetime.now(UTC)
            sent: list[str] = []
            identifiers = list(active)
            for start in range(0, len(identifiers), 200):
                response = await client.put(
                    f"{self._manager}/active-response",
                    headers=headers,
                    params={"agents_list": ",".join(identifiers[start : start + 200])},
                    json={"command": self._command, "arguments": [], "alert": {"data": {"srcip": ip}}},
                )
                if response.status_code >= 400 and not sent:
                    raise WazuhError(f"the Wazuh manager refused the block: {self._detail(response)}")
                if response.status_code < 400:
                    sent += response.json()["data"]["affected_items"]
        if not sent:
            raise WazuhError("the Wazuh manager could not send the block to any agent")

        confirmed, failed = await self._wait_for_outcome(ip, since=started, expected=set(sent))
        if failed == set(sent):
            raise WazuhError(
                f"the firewall could not be changed on {', '.join(sorted(active[i] for i in failed))}; is iptables installed there?"
            )
        result = {
            "success": True,
            "action": "block_ip",
            "ip": ip,
            "duration_seconds": seconds,
            "expires_at": (started + timedelta(seconds=seconds)).isoformat(timespec="seconds"),
            "confirmed_on": sorted(active[i] for i in sent if i in confirmed),
            "failed_on": sorted(active[i] for i in failed),
            "unconfirmed_on": sorted(active[i] for i in sent if i not in confirmed | failed),
            "not_covered": sorted(skipped + [active[i] for i in active if i not in sent]),
        }
        result["summary"] = self._summary(result)
        logger.info("wazuh.block_ip.sent", ip=ip, sent=len(sent), confirmed=len(confirmed))
        return result

    @staticmethod
    def _linux(agent: dict[str, Any]) -> bool:
        platform = (agent.get("os") or {}).get("platform", "")
        return bool(platform) and platform not in ("windows", "darwin")

    @staticmethod
    def _detail(response: httpx.Response) -> str:
        try:
            body = response.json()
        except ValueError:
            return f"HTTP {response.status_code}"
        return str(body.get("detail") or body.get("title") or f"HTTP {response.status_code}")[:300]

    @staticmethod
    def _summary(result: dict[str, Any]) -> str:
        confirmed, unconfirmed = result["confirmed_on"], result["unconfirmed_on"]
        parts = [f"{result['ip']} is blocked on {', '.join(confirmed)}." if confirmed else f"Block of {result['ip']} sent."]
        if result["failed_on"]:
            parts.append(f"FAILED on {', '.join(result['failed_on'])}: the firewall there could not be changed.")
        if unconfirmed:
            parts.append(f"No confirmation yet from {', '.join(unconfirmed)}.")
        if result["not_covered"]:
            parts.append(f"Not covered: {', '.join(result['not_covered'])}.")
        parts.append(f"The block ends by itself within {max(1, result['duration_seconds'] // 60)} minutes.")
        return " ".join(parts)

    async def _wait_for_outcome(self, ip: str, *, since: datetime, expected: set[str]) -> tuple[set[str], set[str]]:
        """The agents that confirmed the block, and those that reported a failure."""
        deadline = time.monotonic() + CONFIRM_SECONDS
        blocking: set[str] = set()
        failed: set[str] = set()
        while self._indexer and time.monotonic() < deadline:
            # The whole block period, not only this request: an agent already
            # blocking the address ignores the repeat and logs nothing new.
            blocking = await self.blocking_agents(ip) or set()
            failed = await self._failed_agents(since) - blocking
            if expected <= blocking | failed:
                break
            await asyncio.sleep(_CONFIRM_INTERVAL)
        return blocking & expected, failed & expected

    async def _failed_agents(self, since: datetime) -> set[str]:
        records = await self._records([{"term": {"rule.id": _FAILED_RULE_ID}}], since=since) or []
        return {agent for agent, _, _ in records}

    async def blocking_agents(self, ip: str) -> set[str] | None:
        """Agents with a block of ``ip`` in force. None when unreadable."""
        if not self._indexer:
            return None
        since = datetime.now(UTC) - timedelta(seconds=self._timeout_seconds())
        changes = await self._records(
            [{"term": {"rule.id": _CHANGING_RULE_ID}}, {"term": {"data.parameters.alert.data.srcip": ip}}], since=since
        )
        if not changes:
            return None if changes is None else set()
        latest: dict[str, datetime] = {}
        for agent, _, at in changes:
            latest[agent] = max(at, latest.get(agent, at))
        outcomes = await self._records(
            [{"terms": {"rule.id": [_FINISHED_RULE_ID, _FAILED_RULE_ID]}}, {"terms": {"agent.id": list(latest)}}],
            since=min(latest.values()) - _SAME_RUN,
        )
        if outcomes is None:
            return None
        blocking = set()
        for agent, changed_at in latest.items():
            seen = {rule for name, rule, at in outcomes if name == agent and abs(at - changed_at) <= _SAME_RUN}
            if _FINISHED_RULE_ID in seen and _FAILED_RULE_ID not in seen:
                blocking.add(agent)
        return blocking

    async def _records(self, filters: list[dict[str, Any]], *, since: datetime) -> list[tuple[str, str, datetime]] | None:
        """(agent id, rule id, time) of the matching alerts, newest first. None when unreadable."""
        query = {
            "size": 10000,
            "_source": ["agent.id", "rule.id", "timestamp"],
            "sort": [{"timestamp": "desc"}],
            # Two clocks: the manager stamps the alert, this service `since`.
            "query": {"bool": {"filter": [*filters, {"range": {"timestamp": {"gte": (since - timedelta(seconds=5)).isoformat()}}}]}},
        }
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=self._verify) as client:
                response = await client.post(f"{self._indexer}/{self._index_pattern}/_search", auth=self._indexer_auth, json=query)
                response.raise_for_status()
                rows = [hit["_source"] for hit in response.json()["hits"]["hits"]]
                return [(row["agent"]["id"], row["rule"]["id"], datetime.fromisoformat(row["timestamp"])) for row in rows]
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            logger.warning("wazuh.confirmation_unreadable", error=str(exc))
            return None
