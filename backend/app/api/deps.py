"""Helpers of the route handlers."""
from fastapi import HTTPException


def get_or_404(s, model, id):
    obj = s.get(model, id)
    if not obj:
        raise HTTPException(404, f"{model.__name__} {id} non trovato")
    return obj
