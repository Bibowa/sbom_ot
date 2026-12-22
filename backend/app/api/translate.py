"""Italian reading of the vendors' remedies (services/translate.py)."""
from typing import Annotated

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from ..services import translate

router = APIRouter(prefix="/api")


class TextsIn(BaseModel):
    texts: list[Annotated[str, Field(max_length=20000)]] = Field(max_length=20)


@router.post("/translate")
def to_italian(body: TextsIn):
    if not translate.available():
        raise HTTPException(503, "Traduzione non disponibile: modello assente")
    return {"texts": translate.to_italian(body.texts)}
