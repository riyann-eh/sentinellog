"""Pydantic request/response models for the server API."""

from __future__ import annotations

from typing import Any, Optional

from pydantic import BaseModel, Field


class RawEvent(BaseModel):
    """A raw Windows-style event as shipped by an agent."""
    event_id: int
    timestamp: str                      # ISO-8601
    host: str
    fields: dict[str, Any] = Field(default_factory=dict)
    raw: Optional[str] = None


class IngestRequest(BaseModel):
    agent_id: str
    host: str
    os: Optional[str] = None
    events: list[RawEvent]


class IngestResponse(BaseModel):
    ingested: int
    detections: int
    incidents_touched: int


class RegisterRequest(BaseModel):
    agent_id: str
    host: str
    os: Optional[str] = None


class RespondResponse(BaseModel):
    incident_id: str
    status: str
    actions: list[dict[str, Any]]


class AgentCommand(BaseModel):
    command_id: str
    action: str                         # block_ip | disable_account | kill_session
    target: str
    incident_id: str
