"""Queries shared by the API, the scan and the scheduler."""
from sqlalchemy import select

from .models import Source


def active_source_ids(s):
    """Ids of the sources whose data is used (scans, CPE suggestions): enabled, and if a group member,
    with an enabled group."""
    off = set(s.scalars(select(Source.id).where(~Source.enabled)))
    return {i for i, p in s.execute(select(Source.id, Source.parent_id)) if i not in off and p not in off}


def family(s, sid):
    """The source id plus, for a group, its members' ids."""
    return [sid] + list(s.scalars(select(Source.id).where(Source.parent_id == sid)))
