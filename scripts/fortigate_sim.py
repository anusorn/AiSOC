#!/usr/bin/env python3
"""A stand-in FortiGate, for trying the block and the logs before touching a real one.

    logs    send FortiGate-format syslog to Wazuh        (standard library only)
    serve   answer the REST API calls AiSOC blocks with  (runs in AiSOC's actions image)

It is not FortiOS. `serve` knows address objects, address groups and one deny
policy, and refuses what FortiOS refuses about them: an unknown member, an
empty group, a wrong token. `GET /sim/verdict?src=<ip>` says whether the policy
would drop that source. The log lines follow FortiOS 7 `format default`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import socket
import ssl
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

DEVICE = 'devname="FGT-SIM" devid="FGT60F0000000000"'

#: kind → everything after the time stamp. `{ip}` is the outside address.
LOGS = {
    "ips": (
        'logid="0419016384" type="utm" subtype="ips" eventtype="signature" level="alert" vd="root" severity="critical" '
        'srcip={ip} srccountry="Reserved" dstip=192.168.10.20 srcintf="wan1" srcintfrole="wan" dstintf="internal" dstintfrole="lan" '
        'sessionid=4017 action="detected" proto=6 service="HTTPS" policyid=7 attack="Apache.Log4j.Error.Log.Remote.Code.Execution" '
        'srcport=46810 dstport=443 hostname="www.example.com" url="/" direction="incoming" attackid=51006 profile="default" '
        'msg="applications3: Apache.Log4j.Error.Log.Remote.Code.Execution" crscore=50 crlevel="critical"'
    ),
    "admin": (
        'logid="0100032002" type="event" subtype="system" level="alert" vd="root" logdesc="Admin login failed" sn="0" user="admin" '
        'ui="https({ip})" method="https" srcip={ip} dstip=192.168.10.1 action="login" status="failed" reason="passwd_invalid" '
        'msg="Administrator admin login failed from https({ip}) because of invalid password"'
    ),
    "vpn": (
        'logid="0101039426" type="event" subtype="vpn" level="alert" vd="root" logdesc="SSL VPN login fail" action="ssl-login-fail" '
        'tunneltype="ssl-web" tunnelid=0 remip={ip} user="somchai" group="N/A" dst_host="N/A" reason="sslvpn_login_unknown_user" '
        'msg="SSL user failed to logged in"'
    ),
    "deny": (
        'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip={ip} srcport=40001 srcintf="wan1" '
        'srcintfrole="wan" dstip=192.168.10.20 dstport=22 dstintf="internal" dstintfrole="lan" sessionid=6000 proto=6 action="deny" '
        'policyid=1 policytype="policy" service="SSH" trandisp="noop" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0'
    ),
}
#: Wazuh raises repeated login failures to level 7 only after 18 in 45 seconds.
REPEAT = {"ips": 1, "admin": 20, "vpn": 20, "deny": 1}


def log_line(kind: str, ip: str, now: dt.datetime) -> str:
    stamp = f'date={now:%Y-%m-%d} time={now:%H:%M:%S} {DEVICE} eventtime={int(now.timestamp() * 1e9)} tz="{now:%z}"'
    return f"<189>{stamp} {LOGS[kind].format(ip=ip)}"


def send_logs(kinds: list[str], ip: str, host: str, port: int) -> None:
    ipaddress.ip_address(ip)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        for kind in kinds:
            for _ in range(REPEAT[kind]):
                sender.sendto(log_line(kind, ip, dt.datetime.now().astimezone()).encode(), (host, port))
                time.sleep(0.05)
            print(f"sent {REPEAT[kind]} '{kind}' log(s) for {ip} to {host}:{port}/udp")


class Firewall:
    """The objects the block touches, with FortiOS's rules about them."""

    def __init__(self, group: str) -> None:
        self.addresses = {"aisoc-none": "0.0.0.0 255.255.255.255"}
        self.groups = {group: ["aisoc-none"]}
        self.deny_policy_sources = [group]

    def create_address(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        name = str(body.get("name") or "")
        if name in self.addresses:
            return 500, {"error": -5, "cli_error": "Entry already exists"}
        try:
            ipaddress.IPv4Network(str(body.get("subnet")).replace(" ", "/"))
        except ValueError:
            return 500, {"error": -8, "cli_error": "invalid subnet"}
        self.addresses[name] = str(body["subnet"])
        return 200, {}

    def set_members(self, group: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        names = [str(member.get("name")) for member in body.get("member") or []]
        if not names:
            return 500, {"error": -56, "cli_error": "member is empty"}
        if any(name not in self.addresses for name in names):
            return 500, {"error": -3, "cli_error": "entry not found in datasource"}
        self.groups[group] = names
        return 200, {}

    def drops(self, source: str) -> bool:
        address = ipaddress.ip_address(source)
        members = [name for group in self.deny_policy_sources for name in self.groups[group]]
        return any(address in ipaddress.ip_network(self.addresses[name].replace(" ", "/")) for name in members)


def handler_for(firewall: Firewall, token: str) -> type[BaseHTTPRequestHandler]:
    prefix = "/api/v2/cmdb/firewall/"

    class Handler(BaseHTTPRequestHandler):
        def _answer(self, status: int, body: dict[str, Any]) -> None:
            raw = json.dumps({"http_status": status, "status": "success" if status == 200 else "error", **body}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self) -> None:
            url = urlparse(self.path)
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
            if self.command == "GET" and url.path == "/sim/verdict":
                source = parse_qs(url.query).get("src", [""])[0]
                self._answer(200, {"src": source, "verdict": "deny" if firewall.drops(source) else "accept"})
                return
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._answer(401, {})
                return
            kind, _, name = url.path.removeprefix(prefix).strip("/").partition("/")
            name = unquote(name)
            if not url.path.startswith(prefix) or kind not in ("address", "addrgrp"):
                self._answer(403, {})  # the API administrator's profile covers address objects only
            elif self.command == "POST" and kind == "address" and not name:
                self._answer(*firewall.create_address(body))
            elif kind == "addrgrp" and name not in firewall.groups:
                self._answer(404, {})
            elif self.command == "GET" and kind == "addrgrp":
                self._answer(200, {"results": [{"name": name, "member": [{"name": item} for item in firewall.groups[name]]}]})
            elif self.command == "PUT" and kind == "addrgrp":
                self._answer(*firewall.set_members(name, body))
            else:
                self._answer(405, {})

        do_GET = do_POST = do_PUT = _handle  # noqa: N815 — BaseHTTPRequestHandler's spelling

    return Handler


def self_signed(host: str, directory: Path) -> tuple[Path, Path]:
    """A certificate like the one a FortiGate ships with: nobody vouches for it."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    now = dt.datetime.now(dt.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    paths = directory / "sim.crt", directory / "sim.key"
    paths[0].write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    paths[1].write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return paths


def serve(host: str, port: int) -> None:
    token = os.environ.get("FORTIGATE_SIM_TOKEN", "")
    if not token:
        raise SystemExit("FORTIGATE_SIM_TOKEN is not set")
    server = ThreadingHTTPServer(("0.0.0.0", port), handler_for(Firewall("aisoc-blocked"), token))  # noqa: S104 — in a container
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as directory:
        context.load_cert_chain(*self_signed(host, Path(directory)))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"simulated FortiGate on https://{host}:{port}", flush=True)
    server.serve_forever()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    logs = commands.add_parser("logs")
    logs.add_argument("kinds", nargs="*", metavar="kind", help=f"any of {', '.join(LOGS)}; default ips")
    logs.add_argument("--ip", default="203.0.113.77", help="the outside address in the logs")
    logs.add_argument("--host", default="127.0.0.1", help="where Wazuh is")
    logs.add_argument("--port", type=int, default=514)
    server = commands.add_parser("serve")
    server.add_argument("--host", default="fortigate-sim")
    server.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    if args.command == "serve":
        serve(args.host, args.port)
        return
    unknown = set(args.kinds) - set(LOGS)
    if unknown:
        parser.error(f"unknown kind: {', '.join(sorted(unknown))}")
    send_logs(args.kinds or ["ips"], args.ip, args.host, args.port)


if __name__ == "__main__":
    sys.exit(main())
