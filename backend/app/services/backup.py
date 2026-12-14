"""Database backup as a .zip holding one SQL file (sbom_ot.sql), without the data mirrored from the sources (hundreds of MB, downloaded again):
  pre-data | data (mirror tables left empty) | advisories that findings point to | post-data | sources reset
all read from one snapshot. The sources are reset (no resume point, due now) so after a restore the mirror refills.
Restore replays the file on an empty schema in one psql transaction: a bad or truncated file changes nothing.
CLI (the updater's pre-update backup): python -m app.services.backup > file.zip"""
import subprocess
import sys
import zipfile

import psycopg

from ..config.settings import DATABASE_URL

PG_URL = DATABASE_URL.replace("postgresql+psycopg://", "postgresql://")  # libpq form for psycopg and the pg_* tools
SQL_NAME = "sbom_ot.sql"  # the only entry of the zip
MIRROR = ("advisory", "advisory_cpe", "advisory_cve", "advisory_pkg", "cve_info", "sync_log")
HEAD = b"-- sbom_ot backup\n"
END = b"\n-- sbom_ot backup end\n"
RESET_SOURCES = (b"UPDATE public.source SET watermark = '', next_run_at = NULL, status = 'mai', "
                 b"message = 'da riscaricare dopo il ripristino di un backup';\n")


def _pg_dump(snapshot, section):
    p = subprocess.Popen(["pg_dump", "--no-owner", "--no-acl", f"--snapshot={snapshot}", f"--section={section}",
                          *(f"--exclude-table-data={t}" for t in MIRROR), "-d", PG_URL], stdout=subprocess.PIPE)
    yield from iter(lambda: p.stdout.read(1 << 20), b"")
    if p.wait():
        raise RuntimeError(f"pg_dump {section} fallito")  # mid-stream: the file has no END, restore refuses it


def _sql():
    with psycopg.connect(PG_URL) as conn:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        snapshot = conn.execute("SELECT pg_export_snapshot()").fetchone()[0]  # held while this transaction lives
        yield HEAD
        yield from _pg_dump(snapshot, "pre-data")
        yield from _pg_dump(snapshot, "data")
        # the triage keeps its advisories (findings reference them by pk); loaded before post-data adds the FKs
        yield b"\nCOPY public.advisory FROM stdin;\n"
        with conn.cursor().copy("COPY (SELECT * FROM advisory WHERE pk IN (SELECT advisory_pk FROM finding)) TO STDOUT") as cp:
            for block in cp:
                yield bytes(block)
        yield b"\\.\n\n"
        yield from _pg_dump(snapshot, "post-data")
        yield RESET_SOURCES + END


class _Pipe:
    """Write-only, unseekable sink: zipfile then streams (data descriptors) and the bytes are taken as they come."""
    def __init__(self):
        self.buf = bytearray()

    def write(self, b):
        self.buf += b
        return len(b)

    def flush(self):
        pass

    def take(self):
        out, self.buf = bytes(self.buf), bytearray()
        return out


def dump_chunks():
    """The backup .zip as a stream of chunks."""
    pipe = _Pipe()
    with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as zf:
        with zf.open(SQL_NAME, "w", force_zip64=True) as f:  # size unknown up front
            for part in _sql():
                f.write(part)
                if chunk := pipe.take():
                    yield chunk
    yield pipe.take()


def restore(zip_path):
    """Replace the whole database with a backup file; raises ValueError with a readable reason."""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            sql = zf.read(SQL_NAME)
    except (zipfile.BadZipFile, KeyError, OSError):  # not a zip, truncated (no central directory), other zip
        raise ValueError("Il file non è un backup di sbom_ot (atteso .zip) o è incompleto")
    if not sql.startswith(HEAD):
        raise ValueError("Il file non è un backup di sbom_ot")
    if not sql.endswith(END):
        raise ValueError("Backup incompleto (file troncato)")
    # other connections (a running sync, an open transaction) would block the drop: the whole database is replaced
    # anyway, so they are closed; their work fails and the scheduler starts again afterwards
    prefix = (b"SET lock_timeout = '30s';\n"
              b"SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity\n"
              b"  WHERE datname = current_database() AND pid <> pg_backend_pid();\n"
              b"DROP SCHEMA public CASCADE;\nCREATE SCHEMA public;\n")
    r = subprocess.run(["psql", "-q", "-X", "--single-transaction", "-v", "ON_ERROR_STOP=1", "-d", PG_URL],
                       input=prefix + sql, capture_output=True)
    if r.returncode:
        raise ValueError("Ripristino fallito, database invariato: " + r.stderr.decode(errors="replace").strip()[-500:])


if __name__ == "__main__":
    for chunk in dump_chunks():
        sys.stdout.buffer.write(chunk)
