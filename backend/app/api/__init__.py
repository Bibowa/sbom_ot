"""HTTP API: one router per section. Handlers validate input and map errors to HTTP; logic is in services/."""
from . import advisories, products, sources

routers = [products.router, advisories.router, sources.router]
