"""Helpers of the route handlers."""
from urllib.parse import quote

from fastapi import HTTPException, Response, UploadFile

MAX_SIZE = 50 * 1024 * 1024  # ponytail: whole file in memory and in bytea; move to a volume if files get bigger


def get_or_404(s, model, id):
    obj = s.get(model, id)
    if not obj:
        raise HTTPException(404, f"{model.__name__} {id} non trovato")
    return obj


async def read(file: UploadFile):
    """Uploaded file -> (name, content type, bytes); refuses empty and oversized files."""
    data = await file.read()
    if not data:
        raise HTTPException(400, "File vuoto")
    if len(data) > MAX_SIZE:
        raise HTTPException(413, f"File troppo grande (massimo {MAX_SIZE // 1024 // 1024} MB)")
    return file.filename or "documento", file.content_type or "", data


def download(name, ctype, data, inline=False):
    disp = "inline" if inline else "attachment"
    return Response(data, media_type=ctype or "application/octet-stream",
                    headers={"Content-Disposition": f"{disp}; filename*=UTF-8''{quote(name)}",
                             "X-Content-Type-Options": "nosniff"})
