"""HTTP API: one router per section. Handlers validate input and map errors to HTTP; logic is in services/."""
from . import advisories, auth, backup, customers, devices, documents, mail_templates, products, sources, tools, translate, version

routers = [products.router, customers.router, mail_templates.router, devices.router, documents.router, advisories.router, sources.router, tools.router, translate.router, auth.router, backup.router, version.router]
