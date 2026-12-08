"""Request bodies of the API."""
from pydantic import BaseModel


class ProductIn(BaseModel):
    name: str
    vendor: str = ""
    description: str = ""


class ComponentIn(BaseModel):
    cpe: str | None = None
    cpe_source: str = "manual"  # nvd | csaf when picked from the suggestions
    purl: str | None = None
    model: str | None = None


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


class MembersIn(BaseModel):
    enabled: bool
    ids: list[int] | None = None  # None: every member
