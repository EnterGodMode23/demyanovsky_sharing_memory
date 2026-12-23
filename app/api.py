from fastapi import APIRouter, Depends, Query, Request, Response

from app import auth, db, service
from app.errors import AppError
from app.schemas import EventCreate, MemoryCreate, MemoryUpdate, SyncRequest

router = APIRouter(prefix="/v1")


def get_conn(request: Request):
    with db.open_db(request.app.state.db_path) as conn:
        yield conn


def get_client(request: Request, conn=Depends(get_conn)) -> auth.Client:
    return auth.authenticate(conn, request.headers.get("authorization"))


@router.post("/memories", status_code=201)
def create_memory(
    body: MemoryCreate,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    memory = service.save_memory(
        conn, client, text=body.text, area=body.area, type=body.type, source=body.source
    )
    # commit before the response is sent: yield-dependency teardown runs after it
    conn.commit()
    return memory


@router.get("/memories")
def list_memories(
    q: str | None = None,
    area: str | None = None,
    type: str | None = None,
    updated_since: str | None = None,
    limit: int = 20,
    offset: int = 0,
    compact: bool = False,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    return service.search_memory(
        conn,
        client,
        q=q,
        area=area,
        type=type,
        updated_since=updated_since,
        limit=limit,
        offset=offset,
        compact=compact,
    )


@router.patch("/memories/{memory_id}")
def patch_memory(
    memory_id: int,
    body: MemoryUpdate,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    fields = body.model_dump(exclude_unset=True)
    if any(value is None for value in fields.values()):
        raise AppError(422, "validation_error", "fields must not be null")
    memory = service.update_memory(conn, client, memory_id, **fields)
    conn.commit()
    return memory


@router.post("/events", status_code=201)
def create_event(
    body: EventCreate,
    response: Response,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    event, created = service.add_event(
        conn,
        client,
        project=body.project,
        type=body.type,
        data=body.data,
        occurred_at=body.occurred_at,
        idempotency_key=body.idempotency_key,
    )
    conn.commit()
    if not created:
        response.status_code = 200
    return event


@router.get("/events")
def list_events(
    project: str,
    type: str | None = None,
    from_: str | None = Query(None, alias="from"),
    to: str | None = None,
    limit: int = 100,
    offset: int = 0,
    compact: bool = False,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    return service.get_events(
        conn,
        client,
        project=project,
        type=type,
        from_=from_,
        to=to,
        limit=limit,
        offset=offset,
        compact=compact,
    )


@router.post("/sync")
def sync_batch(
    body: SyncRequest,
    client: auth.Client = Depends(get_client),
    conn=Depends(get_conn),
):
    result = service.sync_batch(
        conn,
        client,
        memories=[memory.model_dump() for memory in body.memories],
        events=[event.model_dump() for event in body.events],
    )
    conn.commit()
    return result
