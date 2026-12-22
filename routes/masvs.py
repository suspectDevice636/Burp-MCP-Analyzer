"""OWASP MASVS checklist for the selected (iOS) engagement."""

from fastapi import APIRouter, Depends, HTTPException

from deps import Ctx, current, writable
from routes.wstg import TestNote
from services import masvs

router = APIRouter()


@router.get("/masvs")
async def checklist(ctx: Ctx = Depends(current)):
    """Every MASVS control with how to check it and this engagement's status and notes."""
    return masvs.build_view(ctx.store.list_findings(), ctx.store.wstg_notes())


@router.put("/masvs/{control}")
async def set_note(control: str, body: TestNote, ctx: Ctx = Depends(writable)):
    cid = control.upper()
    if cid not in masvs.CONTROLS:
        raise HTTPException(404, f"Unknown MASVS v{masvs.VERSION} control '{control}'")
    ctx.store.set_wstg_note(cid, body.status, body.note)  # same notes table; ids cannot collide
    return {"id": cid, **body.model_dump()}
