"""Small helpers shared by services and API."""


def row(obj):
    """ORM object -> dict of its columns."""
    return {c.name: getattr(obj, c.name) for c in obj.__table__.columns}


def chunks(items, n=500):
    """Slices of at most n items (IN lists stay under the bind-parameter limit)."""
    items = list(items)
    for i in range(0, len(items), n):
        yield items[i:i + n]
