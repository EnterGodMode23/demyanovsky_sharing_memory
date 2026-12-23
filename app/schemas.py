from pydantic import BaseModel, ConfigDict, Field


class MemoryCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    area: str
    type: str
    source: str | None = None


class MemoryUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str | None = None
    area: str | None = None
    type: str | None = None


class EventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project: str
    type: str
    data: dict
    occurred_at: str | None = None
    idempotency_key: str | None = None


class SyncMemory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str
    text: str
    area: str
    type: str
    source: str | None = None


class SyncEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project: str
    type: str
    data: dict
    occurred_at: str | None = None
    idempotency_key: str | None = None


class SyncRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    memories: list[SyncMemory] = Field(default_factory=list)
    events: list[SyncEvent] = Field(default_factory=list)
