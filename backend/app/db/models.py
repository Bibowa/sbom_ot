"""ORM models. The schema itself is owned by the Alembic migrations (backend/migrations)."""
from datetime import date, datetime

from sqlalchemy import JSON, Float, ForeignKey, Index, LargeBinary, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .session import Base, now

# ---------------------------------------------------------------- inventory


class Customer(Base):
    """Who the objects (lines) were delivered to: contacts, cyber maintenance contract, what to notify (services/notify.py)."""
    __tablename__ = "customer"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    contact_first: Mapped[str] = mapped_column(String(100), default="")
    contact_last: Mapped[str] = mapped_column(String(200), default="")
    phone: Mapped[str] = mapped_column(String(50), default="")
    address: Mapped[str] = mapped_column(String(300), default="")
    emails: Mapped[list] = mapped_column(JSON, default=list)  # recipients of the notifications
    notes: Mapped[str] = mapped_column(Text, default="")
    contract: Mapped[bool] = mapped_column(default=False)
    contract_ref: Mapped[str] = mapped_column(String(100), default="")
    contract_start: Mapped[date | None] = mapped_column(default=None)
    contract_end: Mapped[date | None] = mapped_column(default=None)  # last valid day; None = open-ended
    notify: Mapped[bool] = mapped_column(default=True)
    min_severity: Mapped[str] = mapped_column(String(20), default="HIGH")
    muted: Mapped[list] = mapped_column(JSON, default=list)  # device keys not to notify about

    @property
    def contact(self):
        return f"{self.contact_first} {self.contact_last}".strip()


class Notification(Base):
    """New vulnerabilities for a customer: at most one draft each, computed live from its findings; once closed,
    `sent` holds the mail as it was (recipients, subject, text, devices)."""
    __tablename__ = "notification"
    __table_args__ = (Index("uq_notification_draft", "customer_id", unique=True, postgresql_where=text("status = 'draft'")),)
    id: Mapped[int] = mapped_column(primary_key=True)
    customer_id: Mapped[int] = mapped_column(ForeignKey("customer.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(10), default="draft")  # draft | sent | discarded
    template: Mapped[str] = mapped_column(String(20), default="avviso")  # services/mail_templates.py
    created_at: Mapped[datetime] = mapped_column(default=now)
    closed_at: Mapped[datetime | None] = mapped_column(default=None)
    closed_by: Mapped[str] = mapped_column(String(100), default="")
    sent: Mapped[dict] = mapped_column(JSON, default=dict)


class MailTemplate(Base):
    """A customer mail text edited in the app; no row = the original (services/mail_templates.py)."""
    __tablename__ = "mail_template"
    key: Mapped[str] = mapped_column(String(20), primary_key=True)
    subject: Mapped[str] = mapped_column(String(200))
    opening: Mapped[str] = mapped_column(Text)
    closing: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(default=now)
    updated_by: Mapped[str] = mapped_column(String(100), default="")


class Product(Base):
    __tablename__ = "product"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    vendor: Mapped[str] = mapped_column(String(200), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    kind: Mapped[str] = mapped_column(String(20), default="macchina")  # macchina | impianto | software
    order_ref: Mapped[str] = mapped_column(String(100), default="")  # riferimento commessa
    notes: Mapped[str] = mapped_column(Text, default="")
    customer_id: Mapped[int | None] = mapped_column(ForeignKey("customer.id", ondelete="SET NULL"), default=None, index=True)
    releases: Mapped[list["Release"]] = relationship(back_populates="product", cascade="all, delete-orphan")
    documents: Mapped[list["ProductDocument"]] = relationship(back_populates="product", cascade="all, delete-orphan")


class Release(Base):
    __tablename__ = "release"
    __table_args__ = (UniqueConstraint("product_id", "version"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("product.id"))
    version: Mapped[str] = mapped_column(String(100))
    sbom_format: Mapped[str] = mapped_column(String(50), default="")
    created_at: Mapped[datetime] = mapped_column(default=now)
    scan_status: Mapped[str] = mapped_column(String(200), default="mai eseguita")
    product: Mapped[Product] = relationship(back_populates="releases")
    components: Mapped[list["Component"]] = relationship(back_populates="release", cascade="all, delete-orphan")


class Component(Base):
    __tablename__ = "component"
    id: Mapped[int] = mapped_column(primary_key=True)
    release_id: Mapped[int] = mapped_column(ForeignKey("release.id"), index=True)
    type: Mapped[str] = mapped_column(String(50), default="library")
    vendor: Mapped[str] = mapped_column(String(200), default="")
    name: Mapped[str] = mapped_column(String(300))
    version: Mapped[str] = mapped_column(String(100), default="")
    model: Mapped[str] = mapped_column(String(100), default="")  # order number / MLFB, matched against CSAF model_numbers
    purl: Mapped[str] = mapped_column(String(500), default="")
    cpe: Mapped[str] = mapped_column(String(500), default="")
    cpe_source: Mapped[str] = mapped_column(String(20), default="")  # sbom | nvd | csaf | manual
    licenses: Mapped[str] = mapped_column(Text, default="")
    # identity inside the revision (CycloneDX bom-ref, e.g. pn-<MAC> from PRONETA): merging a second SBOM into the
    # same revision skips the components already there; tag = where it sits in the plant (station name, IP)
    ref: Mapped[str] = mapped_column(String(200), default="")
    tag: Mapped[str] = mapped_column(String(200), default="")
    # the component it is nested in (CycloneDX components inside components: device -> firmware, modules)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("component.id", ondelete="SET NULL"), default=None, index=True)
    # catalog device of a `device` component, set by the matching engine (services/devices.py) or by hand
    device_id: Mapped[int | None] = mapped_column(ForeignKey("device.id", ondelete="SET NULL"), default=None, index=True)
    device_status: Mapped[str] = mapped_column(String(10), default="")  # "" | auto | manual | review | new | ignored
    release: Mapped[Release] = relationship(back_populates="components")
    findings: Mapped[list["Finding"]] = relationship(back_populates="component", cascade="all, delete-orphan")


class Device(Base):
    """Device catalog (PLC, HMI, switch…) with a photo. `uid` identifies it also without an order number.
    Linked to the components of the objects through Component.device_id (matching engine: services/devices.py)."""
    __tablename__ = "device"
    id: Mapped[int] = mapped_column(primary_key=True)
    uid: Mapped[str] = mapped_column(String(100), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    vendor: Mapped[str] = mapped_column(String(200), default="")
    model: Mapped[str] = mapped_column(String(100), default="", index=True)  # order number / MLFB
    cpe: Mapped[str] = mapped_column(String(500), default="")  # its words drive the image search in the UI
    category: Mapped[str] = mapped_column(String(100), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    photo_type: Mapped[str] = mapped_column(String(50), default="")  # "" = no photo
    photo_at: Mapped[datetime | None] = mapped_column(default=None)  # cache-buster of the photo URL
    photo: Mapped[bytes | None] = mapped_column(LargeBinary, default=None, deferred=True)


# ---------------------------------------------------------------- documents of the inventory objects


class DocType(Base):
    """A document an object may need (manual, declaration of conformity, …), with an optional template.
    Files live in the database (bytea): the DB backup covers them."""
    __tablename__ = "doc_type"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    template_name: Mapped[str] = mapped_column(String(300), default="")  # "" = no template
    template_type: Mapped[str] = mapped_column(String(200), default="")
    template: Mapped[bytes | None] = mapped_column(LargeBinary, default=None, deferred=True)


class ProductDocument(Base):
    """A document required by an object; file_name "" until the filled-in document is uploaded."""
    __tablename__ = "product_document"
    __table_args__ = (UniqueConstraint("product_id", "doc_type_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("product.id"), index=True)
    doc_type_id: Mapped[int] = mapped_column(ForeignKey("doc_type.id"), index=True)
    file_name: Mapped[str] = mapped_column(String(300), default="")
    content_type: Mapped[str] = mapped_column(String(200), default="")
    data: Mapped[bytes | None] = mapped_column(LargeBinary, default=None, deferred=True)
    uploaded_at: Mapped[datetime | None] = mapped_column(default=None)
    product: Mapped[Product] = relationship(back_populates="documents")
    doc_type: Mapped[DocType] = relationship()


# ---------------------------------------------------------------- vulnerability sources (mirrored)


class Source(Base):
    """A mirrored vulnerability source (types and the fixed set: config/sources.py). `location`: NVD API url |
    CSAF provider-metadata.json | OSV ecosystem | KEV/EUVD json url | EPSS csv.gz url | HMS page.
    kev/euvd_kev/epss produce no advisories: they enrich CVEs (CveInfo).
    Groups: csaf_agg (location = CSAF aggregator.json, members = its providers/publishers) and osv_group
    (location = OSV bucket, members = ecosystems). A member has parent_id; it is synced by its group and is
    active only if both it and its group are enabled. Group option `auto_enable`: new members start enabled."""
    __tablename__ = "source"
    id: Mapped[int] = mapped_column(primary_key=True)
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("source.id"), default=None, index=True)
    options: Mapped[dict] = mapped_column(JSON, default=dict)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    type: Mapped[str] = mapped_column(String(10))
    category: Mapped[str] = mapped_column(String(100), default="")
    location: Mapped[str] = mapped_column(String(500))
    enabled: Mapped[bool] = mapped_column(default=True)
    interval_hours: Mapped[int] = mapped_column(default=24)
    next_run_at: Mapped[datetime | None] = mapped_column(default=None)
    last_sync_at: Mapped[datetime | None] = mapped_column(default=None)
    last_success_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(String(20), default="mai")  # mai | in coda | in corso | ok | errore | interrotto
    message: Mapped[str] = mapped_column(Text, default="")
    # resume point: NVD lastMod (or "full|<start>|<index>" while the first download runs), CSAF updated,
    # OSV/KEV/EPSS etag, EUVD content hash, HMS newest date
    watermark: Mapped[str] = mapped_column(String(100), default="")
    api_key: Mapped[str] = mapped_column(String(100), default="")  # NVD only; never returned by the API
    parent: Mapped["Source | None"] = relationship(remote_side=[id])


class SyncLog(Base):
    """One execution of a source sync (Fonti page log). source_id has no FK: the log outlives a deleted source."""
    __tablename__ = "sync_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int | None] = mapped_column(default=None)
    source_name: Mapped[str] = mapped_column(String(100))
    trigger: Mapped[str] = mapped_column(String(20), default="pianificato")  # pianificato | manuale | sistema
    started_at: Mapped[datetime] = mapped_column(default=now, index=True)
    ended_at: Mapped[datetime | None] = mapped_column(default=None)
    status: Mapped[str] = mapped_column(String(20), default="in corso")  # in corso | ok | errore | interrotto
    message: Mapped[str] = mapped_column(Text, default="")


class Advisory(Base):
    __tablename__ = "advisory"
    __table_args__ = (UniqueConstraint("source_id", "id"), Index("ix_advisory_modified", "modified"))
    pk: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("source.id"), index=True)
    id: Mapped[str] = mapped_column(String(100), index=True)  # CVE-…, GHSA-…, VDE-…, SSA-…, HMSSAR-…
    title: Mapped[str] = mapped_column(Text, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(20), default="")  # CRITICAL | HIGH | MEDIUM | LOW | NONE | ""
    cvss: Mapped[float | None] = mapped_column(Float, default=None)
    vector: Mapped[str] = mapped_column(String(200), default="")
    cwes: Mapped[list] = mapped_column(JSON, default=list)
    cves: Mapped[list] = mapped_column(JSON, default=list)  # also as rows in AdvisoryCve (indexed)
    published: Mapped[str] = mapped_column(String(40), default="")
    modified: Mapped[str] = mapped_column(String(40), default="")
    url: Mapped[str] = mapped_column(String(500), default="")
    references: Mapped[list] = mapped_column(JSON, default=list)
    remediation: Mapped[str] = mapped_column(Text, default="")
    # CSAF: [{"cat": vendor_fix|mitigation|workaround|none_available|no_fix_planned, "text", "url", "cves",
    #         "all": for the whole advisory,
    #         "p": products it applies to, as in `products`}], see services/remedy.py
    remediations: Mapped[list] = mapped_column(JSON, default=list)
    # vendor advisories (CSAF, HMS): affected products as {"m": model key/pattern, "c": cpe base, "n": name key}
    products: Mapped[list] = mapped_column(JSON, default=list)
    source: Mapped[Source] = relationship()


class AdvisoryCpe(Base):
    """NVD: one vulnerable cpeMatch of a CVE."""
    __tablename__ = "advisory_cpe"
    id: Mapped[int] = mapped_column(primary_key=True)
    advisory_pk: Mapped[int] = mapped_column(ForeignKey("advisory.pk"), index=True)
    base: Mapped[str] = mapped_column(String(300), index=True)  # cpe:2.3:part:vendor:product
    version: Mapped[str] = mapped_column(String(100), default="*")
    si: Mapped[str] = mapped_column(String(100), default="")  # versionStartIncluding
    se: Mapped[str] = mapped_column(String(100), default="")  # versionStartExcluding
    ei: Mapped[str] = mapped_column(String(100), default="")  # versionEndIncluding
    ee: Mapped[str] = mapped_column(String(100), default="")  # versionEndExcluding


class AdvisoryCve(Base):
    """One CVE listed by an advisory (Advisory.cves as indexed rows): the KEV/EPSS filters join on it,
    a scan of the JSON lists of every advisory takes seconds."""
    __tablename__ = "advisory_cve"
    id: Mapped[int] = mapped_column(primary_key=True)
    advisory_pk: Mapped[int] = mapped_column(ForeignKey("advisory.pk"), index=True)
    cve: Mapped[str] = mapped_column(String(30), index=True)


class AdvisoryPkg(Base):
    """OSV: one affected package of an advisory."""
    __tablename__ = "advisory_pkg"
    id: Mapped[int] = mapped_column(primary_key=True)
    advisory_pk: Mapped[int] = mapped_column(ForeignKey("advisory.pk"), index=True)
    key: Mapped[str] = mapped_column(String(300), index=True)  # "<ecosystem>|<name>", see matching.purl.pkg_key
    versions: Mapped[list] = mapped_column(JSON, default=list)
    ranges: Mapped[list] = mapped_column(JSON, default=list)  # [[introduced, fixed, last_affected], …]


class CveInfo(Base):
    """Per-CVE prioritisation data: CISA KEV (known exploited), ENISA EUVD KEV dump (exploited, EU view)
    and FIRST EPSS (exploit probability)."""
    __tablename__ = "cve_info"
    __table_args__ = (Index("ix_cve_info_kev", "cve", postgresql_where=text("kev_added <> ''")),  # migration 0007
                      Index("ix_cve_info_euvd", "cve", postgresql_where=text("euvd_added <> ''")),
                      Index("ix_cve_info_eukev", "cve", postgresql_where=text("euvd_sources LIKE '%eukev%'")))
    cve: Mapped[str] = mapped_column(String(30), primary_key=True)
    kev_added: Mapped[str] = mapped_column(String(20), default="")  # "" = not in KEV
    kev_due: Mapped[str] = mapped_column(String(20), default="")
    kev_ransomware: Mapped[bool] = mapped_column(default=False)
    kev_action: Mapped[str] = mapped_column(Text, default="")
    # ENISA KEV dump: every entry is exploited; eukev = ENISA's own EU list (sources contain "eukev_kev"),
    # the others come from CISA KEV. euvd_id stays also for CVEs that leave the dump (it is just an id).
    euvd_id: Mapped[str] = mapped_column(String(30), default="")
    euvd_added: Mapped[str] = mapped_column(String(20), default="")  # "" = not in the ENISA dump
    euvd_sources: Mapped[str] = mapped_column(String(100), default="")  # e.g. "cisa_kev,eukev_kev"
    epss: Mapped[float | None] = mapped_column(Float, default=None)
    epss_pct: Mapped[float | None] = mapped_column(Float, default=None)


# ---------------------------------------------------------------- findings (component x advisory)

STATUSES = ("in_triage", "affected", "not_affected", "fixed", "false_positive")
OPEN_STATUSES = ("in_triage", "affected")


class Finding(Base):
    __tablename__ = "finding"
    __table_args__ = (UniqueConstraint("component_id", "advisory_pk"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    component_id: Mapped[int] = mapped_column(ForeignKey("component.id"), index=True)
    advisory_pk: Mapped[int] = mapped_column(ForeignKey("advisory.pk"), index=True)
    matched_by: Mapped[str] = mapped_column(String(50))  # cpe | purl | model | name
    status: Mapped[str] = mapped_column(String(20), default="in_triage")
    justification: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(default=now, onupdate=now)
    created_at: Mapped[datetime] = mapped_column(default=now)
    resolved_at: Mapped[datetime | None] = mapped_column(default=None)  # set when the status leaves OPEN_STATUSES
    # customer notification that carries it, only for findings added by a sync
    notification_id: Mapped[int | None] = mapped_column(ForeignKey("notification.id", ondelete="SET NULL"), default=None, index=True)
    component: Mapped[Component] = relationship(back_populates="findings")
    advisory: Mapped[Advisory] = relationship()


# ---------------------------------------------------------------- users


class User(Base):
    """A local account; permissions are keys of auth.PERMISSIONS (who may change what)."""
    __tablename__ = "app_user"  # "user" is reserved in PostgreSQL
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(100), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    permissions: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(default=now)

    @property
    def is_admin(self):
        return "users" in self.permissions


class UserSession(Base):
    """A login: the cookie holds the token, the database only its sha256."""
    __tablename__ = "user_session"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("app_user.id", ondelete="CASCADE"), index=True)
    expires_at: Mapped[datetime]
