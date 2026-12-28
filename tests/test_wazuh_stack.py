"""The bundled Wazuh stack and the overlay that links AiSOC to it.

These parse files and expand make variables; they need no Docker.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
STACK = ROOT / "infra" / "compose" / "wazuh"

_spec = importlib.util.spec_from_file_location("wazuh_stack", ROOT / "scripts" / "wazuh_stack.py")
assert _spec and _spec.loader
wazuh_stack = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wazuh_stack)


def _load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


WAZUH = _load(STACK / "docker-compose.yml")
OVERLAY = _load(ROOT / "infra" / "compose" / "docker-compose.wazuh.yml")
CVE_MCP = _load(ROOT / "infra" / "compose" / "docker-compose.cve-mcp.yml")


def test_only_the_services_that_talk_share_a_network() -> None:
    assert {name for name, s in WAZUH["services"].items() if "siem" in s.get("networks", [])} == {"wazuh.indexer", "wazuh.manager"}
    assert {name for name, s in OVERLAY["services"].items() if "siem" in s.get("networks", [])} == {"connectors", "actions"}


def test_both_overlays_allow_the_same_hosts_because_the_last_one_wins() -> None:
    allowed = {
        service["environment"]["AISOC_SSRF_ALLOW_HOSTS"]
        for document in (OVERLAY, CVE_MCP)
        for service in document["services"].values()
        if "AISOC_SSRF_ALLOW_HOSTS" in service.get("environment", {})
    }
    assert allowed == {"wazuh.indexer,wazuh.manager,cve-mcp,${AISOC_SSRF_ALLOW_HOSTS:-}"}


def test_the_rules_aisoc_reads_are_the_rules_the_manager_gets() -> None:
    rules = set(re.findall(r'<rule id="(\d+)"', (STACK / "setup" / "aisoc_rules.xml").read_text()))
    client = (ROOT / "services" / "actions" / "app" / "clients" / "wazuh_client.py").read_text()
    assert rules == set(re.findall(r'^_\w+_RULE_ID = "(\d+)"', client, re.M))


def test_an_older_env_file_gains_new_passwords_and_keeps_the_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    names = list(wazuh_stack.SECRETS)
    env = tmp_path / ".env"
    env.write_text("".join(f"{name}=old-{name}\n" for name in names[:-1]))
    monkeypatch.setattr(wazuh_stack, "ENV_FILE", env)
    monkeypatch.setattr(wazuh_stack, "ROOT", tmp_path)
    monkeypatch.setattr(wazuh_stack, "docker", lambda *args, **_: subprocess.CompletedProcess(args, 0, "", ""))
    wazuh_stack.init()
    after = wazuh_stack.read_env(env)
    assert set(after) == set(names)
    assert all(after[name] == f"old-{name}" for name in names[:-1])


def test_both_stacks_and_the_script_name_the_same_network_and_volume() -> None:
    for document in (WAZUH, OVERLAY):
        assert document["networks"]["siem"] == {"external": True, "name": wazuh_stack.NETWORK}
    assert WAZUH["volumes"]["aisoc-ca"]["name"] == wazuh_stack.CA_VOLUME
    assert OVERLAY["volumes"]["wazuh-ca"]["name"] == wazuh_stack.CA_VOLUME
    assert wazuh_stack.DATA_VOLUME == f"{WAZUH['name']}_indexer-data"


def test_only_agent_and_syslog_ports_are_reachable_from_other_machines() -> None:
    published = {port for service in WAZUH["services"].values() for port in service.get("ports", [])}
    assert published == {
        "${WAZUH_AGENT_BIND:-0.0.0.0}:1514:1514",
        "${WAZUH_AGENT_BIND:-0.0.0.0}:1515:1515",
        "${WAZUH_SYSLOG_BIND:-0.0.0.0}:${WAZUH_SYSLOG_PORT:-514}:514/udp",
        "${WAZUH_DASHBOARD_BIND:-127.0.0.1}:${WAZUH_DASHBOARD_PORT:-8443}:5601",
    }


def test_every_password_the_stack_needs_is_generated() -> None:
    needed = set(re.findall(r"\$\{(WAZUH_\w+_PASSWORD)", (STACK / "docker-compose.yml").read_text()))
    # The responder's is given to the manager by `connect`, not by compose.
    assert needed | {"WAZUH_RESPONDER_PASSWORD"} == set(wazuh_stack.SECRETS)


def test_every_image_is_pinned_to_one_4x_release() -> None:
    tags = {service["image"].partition(":")[2] for service in WAZUH["services"].values()}
    assert len(tags) == 1
    assert re.fullmatch(r"\$\{WAZUH_VERSION:-4\.\d+\.\d+\}", tags.pop())


def test_generated_passwords_satisfy_wazuh_and_survive_its_start_up_scripts() -> None:
    seen = {wazuh_stack.generate_password() for _ in range(200)}
    assert len(seen) == 200
    for value in seen:
        assert 8 <= len(value) <= 64
        assert re.fullmatch(r"[A-Za-z0-9]+-[A-Za-z0-9]+", value)
        assert re.search(r"[a-z]", value) and re.search(r"[A-Z]", value) and re.search(r"\d", value)


@pytest.mark.skipif(shutil.which("make") is None, reason="needs make")
@pytest.mark.parametrize(
    ("present", "expected"),
    [
        ([], "docker compose "),
        (["docker-compose.ports.yml"], "docker compose -f docker-compose.yml -f docker-compose.ports.yml"),
        (["infra/compose/wazuh/.env"], "docker compose -f docker-compose.yml -f infra/compose/docker-compose.wazuh.yml"),
        (
            ["docker-compose.ports.yml", "infra/compose/wazuh/.env"],
            "docker compose -f docker-compose.yml -f docker-compose.ports.yml -f infra/compose/docker-compose.wazuh.yml",
        ),
        (
            ["infra/compose/wazuh/.env", "infra/compose/cve-mcp/.env", "infra/compose/fortigate-sim/.env"],
            "docker compose -f docker-compose.yml -f infra/compose/docker-compose.wazuh.yml"
            " -f infra/compose/docker-compose.cve-mcp.yml -f infra/compose/docker-compose.fortigate-sim.yml",
        ),
    ],
)
def test_make_uses_an_overlay_only_once_its_part_is_set_up(tmp_path: Path, present: list[str], expected: str) -> None:
    shutil.copy(ROOT / "Makefile", tmp_path / "Makefile")
    (tmp_path / "print.mk").write_text("include Makefile\nprint-compose:\n\t@echo '$(COMPOSE)'\n")
    for name in present:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    result = subprocess.run(["make", "-s", "-f", "print.mk", "print-compose"], cwd=tmp_path, capture_output=True, text=True, check=True)
    assert result.stdout.rstrip("\n") == expected
