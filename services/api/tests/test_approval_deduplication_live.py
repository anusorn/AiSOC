"""Repeated alerts about one address ask one question, checked on PostgreSQL."""

from __future__ import annotations

import os
import uuid
from unittest.mock import AsyncMock

import pytest
from app.api.v1.deps import CurrentUser, get_current_user
from app.api.v1.endpoints import approvals
from app.db import database, rls
from app.services.approval_delivery import DeliveryReport
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

BLOCK = {"action_type": "block_ip", "target": "203.0.113.9", "vendor_id": "panos", "parameters": {}}


@pytest.mark.parametrize("role", ["api_service", "analyst"])
async def test_an_identical_pending_block_is_asked_about_once(role, monkeypatch) -> None:
    dsn = os.getenv("AISOC_TEST_POSTGRES_DSN", "")
    if not dsn:
        pytest.skip("requires a migrated test PostgreSQL database")
    engine = create_async_engine(dsn.replace("postgresql://", "postgresql+asyncpg://", 1))
    tenant, actor = uuid.uuid4(), uuid.uuid4()
    user = CurrentUser(
        user_id=actor,
        tenant_id=tenant,
        role=role,
        email=f"{role}-{actor.hex}@example.test",
        resolved_permissions=frozenset({"approvals:write"}),
    )
    app = FastAPI()
    app.include_router(approvals.router, prefix="/api/v1")
    app.dependency_overrides[get_current_user] = lambda: user
    monkeypatch.setattr(approvals, "deliver_approval", AsyncMock(return_value=DeliveryReport()))
    notified = AsyncMock()
    monkeypatch.setattr(approvals, "_notify_realtime", notified)
    try:
        async with engine.connect() as conn:
            await conn.begin()
            await conn.execute(text("INSERT INTO tenants (id, name, slug) VALUES (:t, 'Approvals', :s)"), {"t": tenant, "s": tenant.hex})
            await conn.execute(
                text("INSERT INTO users (id, tenant_id, email, username, hashed_password) VALUES (:u, :t, :e, :e, 'x')"),
                {"u": actor, "t": tenant, "e": user.email},
            )
            sessions = async_sessionmaker(conn, join_transaction_mode="create_savepoint", expire_on_commit=False)
            for module in (database, rls):
                monkeypatch.setattr(module, "AsyncSessionLocal", sessions)
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:

                async def ask(action: dict, requested_by: str = "playbook:block") -> str:
                    response = await client.post(
                        "/api/v1/approvals",
                        json={
                            "title": "Block",
                            "summary": "Block it?",
                            "requested_by": requested_by,
                            "risk_level": "high",
                            "action": action,
                        },
                    )
                    assert response.status_code == 201, response.text
                    return response.json()["id"]

                first = await ask(BLOCK)
                if role == "analyst":
                    assert await ask(BLOCK) != first
                    return
                assert await ask(BLOCK) == first
                assert notified.await_count == 1

                different = [
                    await ask(BLOCK | {"target": "203.0.113.10"}),
                    await ask(BLOCK | {"vendor_id": "fortigate"}),
                    await ask(BLOCK | {"parameters": {"port": 22}}),
                    await ask(BLOCK, requested_by="playbook:other"),
                    await ask({"notes": "a human step"}),
                    await ask({"notes": "a human step"}),
                ]
                assert len({first, *different}) == 7

                await conn.execute(text("UPDATE agent_approvals SET status = 'approved' WHERE id = :i"), {"i": first})
                assert await ask(BLOCK) != first
    finally:
        await engine.dispose()
