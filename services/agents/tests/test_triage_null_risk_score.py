"""Fused alerts carry ``risk_score: null`` when the vendor published none."""

from __future__ import annotations

import uuid

import pytest
from app.agents.triage_agent import _score_alert
from app.models.state import InvestigationState


@pytest.mark.parametrize(
    ("raw", "expected"),
    [({"risk_score": None}, 0.4), ({}, 0.4), ({"risk_score": 0.6}, 0.6)],
)
def test_a_missing_score_falls_back_to_the_heuristic_floor(raw: dict, expected: float) -> None:
    state = InvestigationState(incident_id=uuid.uuid4(), tenant_id=uuid.uuid4(), alert_summary="a login", raw_alert=raw)
    assert _score_alert(state) == ("medium", expected)
