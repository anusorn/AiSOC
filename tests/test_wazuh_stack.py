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


def test_only_the_indexer_and_the_connectors_share_a_network() -> None:
    assert [name for name, s in WAZUH["services"].items() if "siem" in s.get("networks", [])] == ["wazuh.indexer"]
    assert [name for name, s in OVERLAY["services"].items() if "siem" in s.get("networks", [])] == ["connectors"]


def test_both_stacks_and_the_script_name_the_same_network_and_volume() -> None:
    for document in (WAZUH, OVERLAY):
        assert document["networks"]["siem"] == {"external": True, "name": wazuh_stack.NETWORK}
    assert WAZUH["volumes"]["aisoc-ca"]["name"] == wazuh_stack.CA_VOLUME
    assert OVERLAY["volumes"]["wazuh-ca"]["name"] == wazuh_stack.CA_VOLUME
    assert wazuh_stack.DATA_VOLUME == f"{WAZUH['name']}_indexer-data"


def test_only_agent_ports_are_reachable_from_other_machines() -> None:
    published = {port for service in WAZUH["services"].values() for port in service.get("ports", [])}
    assert published == {
        "${WAZUH_AGENT_BIND:-0.0.0.0}:1514:1514",
        "${WAZUH_AGENT_BIND:-0.0.0.0}:1515:1515",
        "${WAZUH_DASHBOARD_BIND:-127.0.0.1}:${WAZUH_DASHBOARD_PORT:-8443}:5601",
    }


def test_every_password_the_stack_needs_is_generated() -> None:
    needed = set(re.findall(r"\$\{(WAZUH_\w+_PASSWORD)", (STACK / "docker-compose.yml").read_text()))
    assert needed == set(wazuh_stack.SECRETS)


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
    ],
)
def test_make_uses_the_overlay_only_once_wazuh_is_set_up(tmp_path: Path, present: list[str], expected: str) -> None:
    shutil.copy(ROOT / "Makefile", tmp_path / "Makefile")
    (tmp_path / "print.mk").write_text("include Makefile\nprint-compose:\n\t@echo '$(COMPOSE)'\n")
    for name in present:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    result = subprocess.run(["make", "-s", "-f", "print.mk", "print-compose"], cwd=tmp_path, capture_output=True, text=True, check=True)
    assert result.stdout.rstrip("\n") == expected
