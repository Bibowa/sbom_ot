"""Request bodies of the API."""
from pydantic import BaseModel


class Segment(BaseModel):
    id: str
    name: str = ""
    x: float
    y: float
    w: float
    h: float
    color: str = ""


class Point(BaseModel):
    x: float
    y: float


class Link(BaseModel):
    """A connection drawn between two components (their canvas keys), e.g. a network cable."""
    id: str
    a: str
    b: str
    label: str = ""


class CanvasIn(BaseModel):
    segments: list[Segment] = []
    items: dict[str, Point] = {}
    links: list[Link] = []


class ProductIn(BaseModel):
    name: str
    vendor: str = ""
    description: str = ""
    kind: str = "macchina"
    order_ref: str = ""
    notes: str = ""
    documents: list[int] | None = None  # required document types; None: leave them as they are


class DeviceIn(BaseModel):
    name: str
    uid: str = ""  # unique identifier; "" = generated from order number, else vendor + name
    vendor: str = ""
    model: str = ""
    cpe: str = ""
    category: str = ""
    description: str = ""


class DeviceLinkIn(BaseModel):
    action: str  # link | ignore | reset
    device_id: int | None = None


class DocTypeIn(BaseModel):
    name: str
    description: str = ""


class ComponentIn(BaseModel):
    """Fields to change (None = unchanged): everything that identifies the component for matching."""
    type: str | None = None
    vendor: str | None = None
    name: str | None = None
    version: str | None = None
    tag: str | None = None
    cpe: str | None = None
    cpe_source: str = "manual"  # nvd | csaf when picked from the suggestions
    purl: str | None = None
    model: str | None = None


class ComponentNew(BaseModel):
    """A component added by hand to an SBOM revision."""
    type: str = "device"
    vendor: str = ""
    name: str
    version: str = ""
    model: str = ""
    cpe: str = ""
    cpe_source: str = "manual"
    purl: str = ""
    licenses: str = ""


class FindingIn(BaseModel):
    status: str
    justification: str = ""


class SourceUpdate(BaseModel):
    name: str | None = None
    category: str | None = None
    location: str | None = None
    enabled: bool | None = None
    interval_hours: int | None = None
    api_key: str | None = None  # NVD only; "" removes it
    auto_enable: bool | None = None  # groups only: new members start enabled


class KeyIn(BaseModel):
    api_key: str


class MembersIn(BaseModel):
    enabled: bool
    ids: list[int] | None = None  # None: every member
