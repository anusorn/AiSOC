"""Deciding a playbook's approval asks the agents service to continue the run."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import httpx
import pytest
from app.api.v1.endpoints import approvals as endpoint


def _row(requested_by: str) -> SimpleNamespace:
    return SimpleNamespace(id=uuid.uuid4(), tenant_id=uuid.uuid4(), requested_by=requested_by)


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[httpx.Request]:
    seen: list[httpx.Request] = []

    def _handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(202, json={})

    real = httpx.AsyncClient
    monkeypatch.setattr(endpoint.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(_handle), **kw))
    monkeypatch.setenv("AGENTS_SERVICE_URL", "http://agents.test")
    monkeypatch.setenv("AISOC_AGENTS_SERVICE_TOKEN", "svc")
    return seen


@pytest.mark.asyncio
async def test_a_playbook_approval_is_forwarded_with_its_tenant(requests: list[httpx.Request]) -> None:
    row = _row("playbook:pb-1")
    await endpoint._resume_playbook_run(row)
    (request,) = requests
    assert str(request.url) == f"http://agents.test/api/v1/playbooks/approvals/{row.id}/resume"
    assert request.headers["authorization"] == "Bearer svc"
    assert request.headers[endpoint.SERVICE_TENANT_HEADER] == str(row.tenant_id)


@pytest.mark.asyncio
async def test_other_approvals_are_not_forwarded(requests: list[httpx.Request]) -> None:
    await endpoint._resume_playbook_run(_row("agent"))
    assert requests == []


@pytest.mark.asyncio
async def test_a_refusal_does_not_fail_the_decision(monkeypatch: pytest.MonkeyPatch) -> None:
    def _refuse(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("agents is down", request=request)

    real = httpx.AsyncClient
    monkeypatch.setattr(endpoint.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(_refuse), **kw))
    await endpoint._resume_playbook_run(_row("playbook:pb-1"))
