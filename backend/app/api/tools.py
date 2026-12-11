"""Tools: PRONETA export(s) -> CycloneDX SBOM to download or import into an object."""
from fastapi import APIRouter, File, Form, HTTPException, UploadFile

from ..services import proneta
from .deps import read

router = APIRouter(prefix="/api/tools")


@router.post("/proneta")
async def proneta_convert(files: list[UploadFile] = File(...), project: str = Form("")):
    """One or more Online Topology CSV exports (e.g. two scans of the same plant) -> merged devices,
    warnings and the SBOM. The same MAC in several scans is one device."""
    scans = []
    for f in files:
        name, _, data = await read(f)
        try:
            scans.append((name, proneta.parse(proneta.decode(data), name)))
        except ValueError as e:
            raise HTTPException(400, str(e))
    devs, issues = proneta.merge(scans)
    return {"devices": [{k: v for k, v in d.items() if k != "modules"} | {"modules": len(d["modules"])} for d in devs],
            "issues": issues, "bom": proneta.to_cdx(devs, project, [n for n, _ in scans])}
