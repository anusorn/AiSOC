"""
Fortinet FortiGate: the firewall AiSOC blocks addresses on.

This integration only responds. A FortiGate already sends its logs by syslog,
usually to a SIEM AiSOC reads, so polling them here as well would raise every
event twice. What a tenant saves is where the firewall is and which address
group AiSOC may edit; ``services/actions`` does the blocking.

AiSOC adds and removes members of one address group. It never creates or
changes a firewall policy: the operator puts that group in a deny policy, and
that is what makes membership a block. ``docs/fortigate-block.md`` has the
FortiOS commands, including an API administrator limited to address objects.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field


class FortiGateConnector(BaseConnector):
    connector_id = "fortigate"
    connector_name = "Fortinet FortiGate"
    connector_category = "network"

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        return (Capability.BLOCK_IP, Capability.ALLOW_IP)

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Block and unblock addresses on a FortiGate by editing one address group that a deny policy uses. "
                "Reads no logs: send those by syslog to the SIEM AiSOC reads."
            ),
            docs_url="/docs/connectors/fortigate",
            fields=[
                Field(
                    "host",
                    "string",
                    "Management address",
                    placeholder="192.168.50.1:443",
                    help_text="Host name or IP of the FortiGate's HTTPS administration, with the port when it is not 443.",
                ),
                Field("api_token", "secret", "REST API token", help_text="From an API administrator that may edit address objects only."),
                Field(
                    "address_group",
                    "string",
                    "Address group",
                    default="aisoc-blocked",
                    help_text="An existing group that a deny policy uses. AiSOC changes its members and nothing else.",
                ),
                Field("vdom", "string", "VDOM", required=False, default="root"),
                Field(
                    "verify_tls",
                    "boolean",
                    "Verify TLS Certificate",
                    required=False,
                    default=True,
                    help_text="A FortiGate ships with a self-signed certificate. Install a trusted one rather than turning this off.",
                ),
            ],
        )

    def __init__(
        self,
        host: str,
        api_token: str,
        address_group: str = "aisoc-blocked",
        vdom: str = "root",
        verify_tls: bool = True,
    ) -> None:
        self._base_url = f"https://{host.strip().removeprefix('https://').rstrip('/')}/api/v2"
        self._token = api_token
        self._group = address_group
        self._vdom = vdom or "root"
        self._verify_tls = bool(verify_tls)

    async def test_connection(self) -> dict[str, Any]:
        """Read the address group: that proves the address, the token and the group at once."""
        result: dict[str, Any] = {"success": False, "connector": self.connector_id}
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=self._verify_tls) as client:
                response = await client.get(
                    f"{self._base_url}/cmdb/firewall/addrgrp/{quote(self._group, safe='')}",
                    params={"vdom": self._vdom},
                    headers={"Authorization": f"Bearer {self._token}"},
                )
        except httpx.RequestError as exc:
            return result | {"error": f"network error: {exc}"}
        if response.status_code == 200:
            return result | {"success": True}
        if response.status_code in (401, 403):
            return result | {"error": "the FortiGate refused the token; check its access profile and trusted hosts"}
        if response.status_code == 404:
            return result | {"error": f"address group '{self._group}' does not exist in VDOM '{self._vdom}'"}
        return result | {"error": f"unexpected status {response.status_code}"}

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        return []
