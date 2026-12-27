"""A decided approval has to continue the run that asked for it.

``resume_after_approval`` existed and passed its tests while nothing in the
product called it, so every approved playbook stayed paused. These tests go
through the two callers: the sweeper's pass and the route the API posts to.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from app.api import playbooks as playbooks_api
from app.playbook import engine, sweeper
from app.playbook import pause as playbook_pause
from app.security.tenant_scope import TenantPrincipal, require_console_or_service_auth
from fastapi import FastAPI
from fastapi.testclient import TestClient

TENANT = str(uuid.uuid4())


def _pause(run_id: str = "run-1") -> playbook_pause.Pause:
    return playbook_pause.Pause(
        id=str(uuid.uuid4()),
        tenant_id=TENANT,
        run_id=run_id,
        playbook_id="pb-1",
        step_index=0,
        step_id="ask",
        run_context={"tenant_id": TENANT},
        step_results=[],
        approval_id=str(uuid.uuid4()),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


@pytest.fixture
def resumes(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def _resume(**kwargs: Any) -> Any:
        calls.append(kwargs)
        if not kwargs["approved"]:
            return None
        return SimpleNamespace(run_id="run-1", context={"tenant_id": TENANT}, trigger_context={})

    monkeypatch.setattr(engine, "resume_after_approval", _resume)
    return calls


def _decided(monkeypatch: pytest.MonkeyPatch, *rows: playbook_pause.DecidedPause) -> list[dict[str, Any]]:
    asked: list[dict[str, Any]] = []

    async def _lookup(**kwargs: Any) -> list[playbook_pause.DecidedPause]:
        asked.append(kwargs)
        return list(rows)

    monkeypatch.setattr(playbook_pause, "decided_approvals", _lookup)
    return asked


@pytest.mark.asyncio
async def test_the_sweeper_resumes_a_decided_approval(monkeypatch: pytest.MonkeyPatch, resumes: list[dict[str, Any]]) -> None:
    async def _nothing(*_: Any, **__: Any) -> list[Any]:
        return []

    pause = _pause()
    _decided(monkeypatch, playbook_pause.DecidedPause(pause, True, "user-1", "go"))
    monkeypatch.setattr(engine, "resume_due_waits", _nothing)
    monkeypatch.setattr(engine, "resume_due_verifications", _nothing)
    monkeypatch.setattr(playbook_pause, "expire_due_returning", _nothing)
    monkeypatch.setattr(engine, "run_timeout_outcomes", _nothing)

    counts = await sweeper.sweep_once()

    assert counts["approvals"] == 1
    assert resumes == [
        {"approval_id": pause.approval_id, "tenant_id": TENANT, "approved": True, "decided_by": "user-1", "comment": "go"},
    ]


@pytest.mark.asyncio
async def test_the_lookup_reads_the_verdict_and_both_tenants(monkeypatch: pytest.MonkeyPatch) -> None:
    pause = _pause()
    seen: list[tuple[str, tuple[Any, ...]]] = []

    class _Conn:
        async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
            seen.append((sql, args))
            row = {name.strip(): getattr(pause, name.strip()) for name in playbook_pause._PAUSE_COLUMNS.split(",")}
            return [{**row, "approval_status": "denied", "approval_decided_by": None, "approval_comment": None}]

    class _Pool:
        @asynccontextmanager
        async def acquire(self):  # noqa: ANN202
            yield _Conn()

    async def _pool() -> Any:
        return _Pool()

    monkeypatch.setattr(playbook_pause, "_pool", _pool)
    decided = await playbook_pause.decided_approvals(approval_id=pause.approval_id, tenant_id=TENANT)

    assert [d.approved for d in decided] == [False]
    assert decided[0].pause.run_id == "run-1"
    sql, args = seen[0]
    assert "a.tenant_id = p.tenant_id" in sql
    assert "a.status IN ('approved', 'denied')" in sql
    assert args == (pause.approval_id, TENANT, 50)


def _client(*, delegated: bool) -> TestClient:
    app = FastAPI()
    app.include_router(playbooks_api.router)
    principal = TenantPrincipal(tenant_ids=frozenset({uuid.UUID(TENANT)}), role="tenant_admin", delegated=delegated)
    app.dependency_overrides[require_console_or_service_auth] = lambda: principal
    return TestClient(app)


def test_the_route_resumes_within_the_callers_tenant(monkeypatch: pytest.MonkeyPatch, resumes: list[dict[str, Any]]) -> None:
    pause = _pause()
    asked = _decided(monkeypatch, playbook_pause.DecidedPause(pause, True, "", ""))

    response = _client(delegated=True).post(f"/api/v1/playbooks/approvals/{pause.approval_id}/resume")

    assert (response.status_code, response.json()) == (202, {"resuming": True})
    assert asked == [{"approval_id": pause.approval_id, "tenant_id": TENANT, "limit": 1}]
    assert [c["approved"] for c in resumes] == [True]


def test_an_undecided_approval_resumes_nothing(monkeypatch: pytest.MonkeyPatch, resumes: list[dict[str, Any]]) -> None:
    _decided(monkeypatch)
    response = _client(delegated=True).post(f"/api/v1/playbooks/approvals/{uuid.uuid4()}/resume")
    assert response.json() == {"resuming": False}
    assert resumes == []


def test_a_console_user_cannot_call_the_route(monkeypatch: pytest.MonkeyPatch, resumes: list[dict[str, Any]]) -> None:
    _decided(monkeypatch, playbook_pause.DecidedPause(_pause(), True, "", ""))
    response = _client(delegated=False).post(f"/api/v1/playbooks/approvals/{uuid.uuid4()}/resume")
    assert response.status_code == 403
    assert resumes == []


def test_a_denied_run_stops_reading_as_paused(monkeypatch: pytest.MonkeyPatch, resumes: list[dict[str, Any]]) -> None:
    pause = _pause("run-denied")
    run = SimpleNamespace(run_id="run-denied", status=engine.RunStatus.PAUSED, error=None)
    monkeypatch.setattr(playbooks_api, "_runs", {})
    playbooks_api._remember(TENANT, run)  # type: ignore[arg-type]
    _decided(monkeypatch, playbook_pause.DecidedPause(pause, False, "", "no"))

    _client(delegated=True).post(f"/api/v1/playbooks/approvals/{pause.approval_id}/resume")

    assert run.status is engine.RunStatus.CANCELLED
    assert run.error == "approval denied"


@pytest.mark.asyncio
async def test_a_paused_run_is_stored_under_the_id_the_caller_was_given(monkeypatch: pytest.MonkeyPatch) -> None:
    suspended: list[str] = []

    async def _suspend(**kwargs: Any) -> playbook_pause.Pause:
        suspended.append(kwargs["run_id"])
        return _pause(kwargs["run_id"])

    async def _approval(*_: Any, **__: Any) -> str:
        return str(uuid.uuid4())

    async def _quiet(*_: Any, **__: Any) -> None:
        return None

    monkeypatch.setattr(playbook_pause, "suspend", _suspend)
    monkeypatch.setattr(engine, "_create_approval", _approval)
    monkeypatch.setattr(engine, "_emit", _quiet)
    monkeypatch.setattr(playbooks_api, "_runs", {})
    playbook = engine.Playbook(
        name="ask first",
        trigger={"on": "manual"},
        steps=[{"id": "ask", "name": "Ask", "type": "approval", "params": {"prompt": "Go?"}}],
    )

    await playbooks_api._execute_and_update(playbook, {"tenant_id": TENANT}, False, "caller-run", TENANT)

    assert suspended == ["caller-run"]
    assert playbooks_api._runs["caller-run"].run.status is engine.RunStatus.PAUSED
