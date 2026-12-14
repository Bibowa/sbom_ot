"""Backup: the whole database as a pg_dump custom archive, and restore of such an archive.
Restore replaces everything (users and logins too) in one transaction: a bad file changes nothing.
Then migrations bring an older backup up to the running version."""
import shutil
import subprocess
import tempfile

from fastapi import APIRouter, File, HTTPException, UploadFile
from fastapi.responses import StreamingResponse

from ..config.settings import DATABASE_URL
from ..db import init_db, now
from ..db.session import engine

router = APIRouter(prefix="/api/backup")
PG_URL = DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")  # libpq form for the pg_* tools


@router.get("")
def export():
    p = subprocess.Popen(["pg_dump", "-Fc", "--no-owner", "--no-acl", "-d", PG_URL], stdout=subprocess.PIPE)

    def chunks():
        try:
            yield from iter(lambda: p.stdout.read(1 << 20), b"")
        finally:
            p.stdout.close()
            p.wait()  # ponytail: a pg_dump failure mid-stream only truncates the download; pg_restore then refuses it

    name = f"sbom_ot-{now():%Y%m%d-%H%M}.dump"
    return StreamingResponse(chunks(), media_type="application/octet-stream",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/restore")
def restore(file: UploadFile = File(...)):
    with tempfile.NamedTemporaryFile(suffix=".dump") as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp.flush()
        if subprocess.run(["pg_restore", "--list", tmp.name], capture_output=True).returncode:
            raise HTTPException(400, "Il file non è un backup di sbom_ot (archivio pg_dump)")
        engine.dispose()  # idle pooled connections would only slow the schema drop
        # empty schema + archive as SQL, in a single psql transaction: any error rolls everything back
        sql = subprocess.run(["pg_restore", "--no-owner", "--no-acl", "-f", "-", tmp.name], capture_output=True, check=True).stdout
        prefix = b"SET lock_timeout = '30s';\nDROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n"
        r = subprocess.run(["psql", "-q", "-X", "--single-transaction", "-v", "ON_ERROR_STOP=1", "-d", PG_URL],
                           input=prefix + sql, capture_output=True)
        if r.returncode:
            raise HTTPException(400, "Ripristino fallito, database invariato: " + r.stderr.decode(errors="replace").strip()[-500:])
    init_db()  # migrations to head, default sources
    return {"ok": True}
