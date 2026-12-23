from typing import Annotated

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from app import auth, db, service
from app.errors import AppError

INSTRUCTIONS = (
    "Personal memory and project events storage. "
    "Search memory before saving to avoid duplicates, and save only when the user explicitly asks to remember something. "
    "Never store passwords, tokens or other secrets. Notes from the phone arrive in area 'inbox'."
)


def _saved_memory(memory: dict) -> dict:
    return {name: memory[name] for name in ("id", "area", "type", "source", "updated_at")}


def _saved_event(event: dict, created: bool) -> dict:
    return {
        "id": event["id"],
        "project": event["project"],
        "type": event["type"],
        "occurred_at": event["occurred_at"],
        "source": event["source"],
        "created": created,
    }


def build_mcp(db_path: str) -> MCPServer:
    mcp = MCPServer("memory", instructions=INSTRUCTIONS)

    def call(ctx: Context, fn):
        headers = ctx.headers or {}
        try:
            with db.open_db(db_path) as conn:
                client = auth.authenticate(conn, headers.get("authorization"))
                return fn(conn, client)
        except AppError as e:
            raise ToolError(f"{e.code}: {e.message}") from e

    @mcp.tool()
    def save_memory(
        ctx: Context,
        text: str,
        area: str,
        type: str,
        source: str | None = None,
    ) -> dict:
        """Save a memory record (fact, decision or note) into an area."""
        memory = call(
            ctx,
            lambda conn, client: service.save_memory(
                conn, client, text=text, area=area, type=type, source=source
            ),
        )
        return _saved_memory(memory)

    @mcp.tool()
    def search_memory(
        ctx: Context,
        q: str | None = None,
        area: str | None = None,
        type: str | None = None,
        updated_since: str | None = None,
        limit: int = 10,
        offset: int = 0,
        compact: bool = True,
    ) -> dict:
        """Search memories by substring q, area, type and updated_since (exclusive). compact=true trims text to 400 chars; set compact=false for full records."""
        return call(
            ctx,
            lambda conn, client: service.search_memory(
                conn,
                client,
                q=q,
                area=area,
                type=type,
                updated_since=updated_since,
                limit=limit,
                offset=offset,
                compact=compact,
            ),
        )

    @mcp.tool()
    def update_memory(
        ctx: Context,
        id: int,
        text: str | None = None,
        area: str | None = None,
        type: str | None = None,
    ) -> dict:
        """Update text, area or type of an existing memory record."""
        memory = call(
            ctx,
            lambda conn, client: service.update_memory(
                conn, client, id, text=text, area=area, type=type
            ),
        )
        return _saved_memory(memory)

    @mcp.tool()
    def add_event(
        ctx: Context,
        project: str,
        type: str,
        data: dict,
        occurred_at: str | None = None,
        idempotency_key: str | None = None,
    ) -> dict:
        """Add a project event; repeating the same idempotency_key in a project returns the first event."""
        event, created = call(
            ctx,
            lambda conn, client: service.add_event(
                conn,
                client,
                project=project,
                type=type,
                data=data,
                occurred_at=occurred_at,
                idempotency_key=idempotency_key,
            ),
        )
        return _saved_event(event, created)

    @mcp.tool()
    def get_events(
        ctx: Context,
        project: str,
        type: str | None = None,
        from_: Annotated[str | None, Field(alias="from")] = None,
        to: str | None = None,
        limit: int = 20,
        offset: int = 0,
        compact: bool = True,
    ) -> dict:
        """Get project events in chronological order; from is inclusive, to is exclusive. compact=true omits source and created_at."""
        return call(
            ctx,
            lambda conn, client: service.get_events(
                conn,
                client,
                project=project,
                type=type,
                from_=from_,
                to=to,
                limit=limit,
                offset=offset,
                compact=compact,
            ),
        )

    @mcp.tool()
    def sync(
        ctx: Context,
        memories: list[dict] | None = None,
        events: list[dict] | None = None,
    ) -> dict:
        """Batch upsert memories by area+key (key,text,area,type,source?) and events by project+idempotency_key; max 200 memories, 500 events."""
        return call(
            ctx,
            lambda conn, client: service.sync_batch(
                conn, client, memories=memories, events=events
            ),
        )

    return mcp
