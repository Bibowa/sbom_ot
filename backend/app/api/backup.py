"""Backup download and restore (logic in services/backup.py). Restore replaces everything, users and logins too;
then migrations bring an older backup up to the running version."""
import shutil
import tempfile

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import StreamingResponse

from ..db import init_db, now
from ..db.session import engine
from ..services import backup

router = APIRouter(prefix="/api/backup")


@router.get("")
def export():
    name = f"sbom_ot-{now():%Y%m%d-%H%M}.zip"
    return StreamingResponse(backup.dump_chunks(), media_type="application/zip",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/restore")
def restore(file: UploadFile = File(...)):
    with tempfile.NamedTemporaryFile(suffix=".zip") as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp.flush()
        try:
            backup.restore(tmp.name)
        except ValueError as e:
            raise HTTPException(400, str(e))
        finally:
            engine.dispose()  # pooled connections may have been closed by the restore: open new ones
    init_db()  # migrations to head, default sources
    return {"ok": True}
