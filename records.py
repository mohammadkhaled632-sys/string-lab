from datetime import datetime, timezone
import json
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from security import now
from storage import Account, Record

router = APIRouter(prefix="/api/records")
KINDS = ("scans", "attempts", "social", "attacks", "sting", "chat")
LIMIT = 100


class NewRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    kind: Literal["scans", "attempts", "social", "attacks", "sting", "chat"]
    score: int = Field(ge=0, le=1000)
    total: int | None = Field(default=None, ge=1, le=1000)
    host: str | None = Field(default=None, min_length=1, max_length=253)
    flags: list[int] | None = Field(default=None, max_length=32)


def owner_records(request):
    return select(Record).where(Record.account_id == request.state.user.id)


@router.get("")
def history(request: Request):
    output = {}
    with Session(request.app.state.engine) as db:
        for kind in KINDS:
            rows = db.scalars(owner_records(request).where(Record.kind == kind)
                              .order_by(Record.id.desc()).limit(LIMIT)).all()
            output[kind] = [
                {**json.loads(row.payload), "date": datetime.fromtimestamp(row.created_at, timezone.utc).isoformat()}
                for row in (rows if kind == "scans" else reversed(rows))
            ]
    return output


@router.post("", status_code=201)
def add(request: Request, data: NewRecord):
    if data.kind == "scans":
        if not data.host or not data.host.isprintable() or data.total is not None or data.score > 100:
            raise HTTPException(400, "Invalid scan record.")
    elif data.host is not None or data.total is None or data.score > data.total:
        raise HTTPException(400, "Invalid training record.")
    if data.flags is not None and (
        data.kind != "chat" or len(set(data.flags)) != data.score
        or len(data.flags) != data.score or any(flag < 0 or flag >= data.total for flag in data.flags)
    ):
        raise HTTPException(400, "Invalid assistant flags.")
    user_id = request.state.user.id
    with Session(request.app.state.engine) as db, db.begin():
        db.execute(select(Account.id).where(Account.id == user_id).with_for_update())
        db.add(Record(account_id=user_id, kind=data.kind,
                      payload=json.dumps(data.model_dump(exclude={"kind"}, exclude_none=True)), created_at=now()))
        db.flush()
        obsolete = (owner_records(request).with_only_columns(Record.id).where(Record.kind == data.kind)
                    .order_by(Record.id.desc()).offset(LIMIT))
        db.execute(delete(Record).where(Record.id.in_(obsolete)))
    return {"saved": True}


@router.delete("")
def clear(request: Request):
    user_id = request.state.user.id
    with Session(request.app.state.engine) as db, db.begin():
        db.execute(select(Account.id).where(Account.id == user_id).with_for_update())
        db.execute(delete(Record).where(Record.account_id == user_id))
    return {"cleared": True}
