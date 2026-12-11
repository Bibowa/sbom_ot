"""Documents: document types with their templates (Documenti page) and the documents each inventory object needs."""
from fastapi import APIRouter, File, HTTPException, UploadFile
from sqlalchemy import func, select

from ..db import DocType, Product, ProductDocument, Session, now
from .deps import download, get_or_404, read
from .schemas import DocTypeIn

router = APIRouter(prefix="/api")


def type_out(t, uses=0):
    return {"id": t.id, "name": t.name, "description": t.description, "template_name": t.template_name, "uses": uses}


def documents_of(p):
    """The documents an object needs, with their state (uploaded or missing)."""
    return sorted(({"doc_type_id": d.doc_type_id, "name": d.doc_type.name, "description": d.doc_type.description,
                    "template_name": d.doc_type.template_name, "file_name": d.file_name, "uploaded_at": d.uploaded_at}
                   for d in p.documents), key=lambda d: d["name"].lower())


def set_documents(s, p, ids):
    """Required document types of an object: kept ones keep their file, removed ones lose it."""
    ids = list(dict.fromkeys(ids))
    if set(ids) - set(s.scalars(select(DocType.id).where(DocType.id.in_(ids)))):
        raise HTTPException(400, "Tipo di documento inesistente")
    have = {d.doc_type_id: d for d in p.documents}
    p.documents = [have.get(i) or ProductDocument(doc_type_id=i) for i in ids]


# ---------------------------------------------------------------- document types & templates


def check(body: DocTypeIn, s, tid=None):
    if not body.name.strip():
        raise HTTPException(400, "Il nome è obbligatorio")
    if s.scalar(select(DocType).where(DocType.name == body.name.strip(), DocType.id != tid)):
        raise HTTPException(409, "Esiste già un documento con questo nome")


@router.get("/doc-types")
def list_types():
    with Session() as s:
        uses = dict(s.execute(select(ProductDocument.doc_type_id, func.count()).group_by(ProductDocument.doc_type_id)).all())
        return [type_out(t, uses.get(t.id, 0)) for t in s.scalars(select(DocType).order_by(func.lower(DocType.name)))]


@router.post("/doc-types")
def create_type(body: DocTypeIn):
    with Session() as s:
        check(body, s)
        t = DocType(name=body.name.strip(), description=body.description)
        s.add(t)
        s.commit()
        return type_out(t)


@router.put("/doc-types/{tid}")
def update_type(tid: int, body: DocTypeIn):
    with Session() as s:
        t = get_or_404(s, DocType, tid)
        check(body, s, tid)
        t.name, t.description = body.name.strip(), body.description
        s.commit()
        return type_out(t)


@router.delete("/doc-types/{tid}")
def delete_type(tid: int):
    """Refused while an object holds an uploaded file of this type (it would be lost); bare requirements go."""
    with Session() as s:
        t = get_or_404(s, DocType, tid)
        docs = s.scalars(select(ProductDocument).where(ProductDocument.doc_type_id == tid)).all()
        if any(d.file_name for d in docs):
            raise HTTPException(409, "Alcuni oggetti hanno già caricato questo documento: rimuovilo prima da quegli oggetti")
        for d in docs:
            s.delete(d)
        s.delete(t)
        s.commit()


@router.post("/doc-types/{tid}/template")
async def upload_template(tid: int, file: UploadFile = File(...)):
    name, ctype, data = await read(file)
    with Session() as s:
        t = get_or_404(s, DocType, tid)
        t.template_name, t.template_type, t.template = name, ctype, data
        s.commit()
        return type_out(t)


@router.delete("/doc-types/{tid}/template")
def delete_template(tid: int):
    with Session() as s:
        t = get_or_404(s, DocType, tid)
        t.template_name, t.template_type, t.template = "", "", None
        s.commit()


@router.get("/doc-types/{tid}/template")
def get_template(tid: int):
    with Session() as s:
        t = get_or_404(s, DocType, tid)
        if not t.template_name:
            raise HTTPException(404, "Nessun template caricato")
        return download(t.template_name, t.template_type, t.template)


# ---------------------------------------------------------------- documents of an object


def product_doc(s, pid, tid):
    get_or_404(s, Product, pid)
    d = s.scalar(select(ProductDocument).where(ProductDocument.product_id == pid, ProductDocument.doc_type_id == tid))
    if not d:
        raise HTTPException(404, "Documento non richiesto per questo oggetto")
    return d


@router.post("/products/{pid}/documents/{tid}")
async def upload_document(pid: int, tid: int, file: UploadFile = File(...)):
    name, ctype, data = await read(file)
    with Session() as s:
        d = product_doc(s, pid, tid)
        d.file_name, d.content_type, d.data, d.uploaded_at = name, ctype, data, now()
        s.commit()
        return {"file_name": d.file_name, "uploaded_at": d.uploaded_at}


@router.get("/products/{pid}/documents/{tid}")
def get_document(pid: int, tid: int):
    with Session() as s:
        d = product_doc(s, pid, tid)
        if not d.file_name:
            raise HTTPException(404, "Documento non ancora caricato")
        return download(d.file_name, d.content_type, d.data)


@router.delete("/products/{pid}/documents/{tid}/file")
def delete_document(pid: int, tid: int):
    """Remove the uploaded file; the object still needs the document."""
    with Session() as s:
        d = product_doc(s, pid, tid)
        d.file_name, d.content_type, d.data, d.uploaded_at = "", "", None, None
        s.commit()
