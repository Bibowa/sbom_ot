"""Runtime settings, read once from the environment (docker-compose.yml sets them)."""
import os

DATABASE_URL = os.getenv("DATABASE_URL", "")  # postgresql+psycopg://user:password@host/db
NVD_API_KEY = os.getenv("NVD_API_KEY", "")  # used when the NVD source has no key of its own (set in the UI)
SCHEDULER_ENABLED = os.getenv("SCHEDULER", "on") != "off"  # the tests turn it off
APP_VERSION = os.getenv("APP_VERSION", "dev")  # release tag, set in the image by .github/workflows/release.yml
GITHUB_REPO = os.getenv("GITHUB_REPO", "Bibowa/sbom_ot")  # where new releases are looked for; empty: no check
UPDATES_DIR = os.getenv("UPDATES_DIR", "/updates")  # volume shared with the updater service (scripts/updater.sh)
STATIC_DIR = os.getenv("STATIC_DIR", "static")  # built Svelte UI, copied there by the Dockerfile
# optional local model for the remediation guide (services/remedy.py): an Ollama server; empty = off
OLLAMA_URL = os.getenv("OLLAMA_URL", "")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:3b")

TRANSLATE_DIR = os.getenv("TRANSLATE_DIR", "")  # en-it model (services/translate.py), set in the image; empty = no translation

# mail server of the customer notifications (services/notify.py); without host and sender: only the .eml download
SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT") or 587)
SMTP_SECURITY = os.getenv("SMTP_SECURITY") or "starttls"  # starttls | ssl | none
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "")

HTTP_TIMEOUT = 120  # seconds, every download
HTTP_USER_AGENT = "sbom_ot"
SYNC_LOG_DAYS = 90  # sync_log retention
