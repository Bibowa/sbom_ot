"""HTTP API: one router per section. Handlers validate input and map errors to HTTP; logic is in services/."""
from . import advisories, auth, backup, devices, documents, products, sources, tools, version

routers = [products.router, devices.router, documents.router, advisories.router, sources.router, tools.router, auth.router, backup.router, version.router]
