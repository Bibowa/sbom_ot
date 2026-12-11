"""HTTP for every feed: one client, pacing per host with backoff on throttling, cooperative stop.
Feed modules call `http.get(...)` through this module (not `from .http import get`), so a test can
replace it in one place."""
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit

import httpx

from ..config.settings import HTTP_TIMEOUT, HTTP_USER_AGENT

client = httpx.Client(timeout=HTTP_TIMEOUT, follow_redirects=True, headers={"User-Agent": HTTP_USER_AGENT})


# ---------------------------------------------------------------- stop


class Cancelled(Exception):
    """The user stopped the running sync (sync.runner.stop_source)."""


cancel = threading.Event()  # set -> every download of the running sync stops at its next request


def check_cancel():
    if cancel.is_set():
        raise Cancelled("interrotta dall'utente")


# ---------------------------------------------------------------- pacing


class HostPace:
    """Pacing of one host (AIMD): a throttling answer doubles the gap between requests and pauses every
    thread talking to that host; each success shrinks the gap a little. The learned gap survives between
    syncs (the portal's limit does not change); the counters are reset at each sync (sync.runner.run)."""
    MAX_GAP = 30.0

    def __init__(self):
        self.lock = threading.Lock()
        self.gap = 0.0  # seconds between two requests
        self.next_at = 0.0  # monotonic time of the next allowed request
        self.reset()

    def reset(self):
        self.requests = self.throttled = 0
        self.waited = 0.0

    def before(self):
        with self.lock:
            t = time.monotonic()
            at = max(t, self.next_at)
            self.next_at = at + self.gap
            self.requests += 1
        if at > t and cancel.wait(at - t):
            check_cancel()

    def success(self):
        with self.lock:
            self.gap = self.gap * 0.97 if self.gap > 0.05 else 0.0

    def throttle(self, wait):
        with self.lock:
            self.throttled += 1
            self.waited += wait
            self.gap = min(max(self.gap * 2, 1.0), self.MAX_GAP)
            self.next_at = max(self.next_at, time.monotonic() + wait)


hosts = defaultdict(HostPace)
notify = None  # set by sync.runner.run: callable(str) that shows a message on the running source


def retry_after(r, attempt):
    """Seconds to wait: the server's Retry-After (seconds or HTTP date), else exponential backoff."""
    v = r.headers.get("Retry-After", "").strip()
    try:
        s = int(v) if v.isdigit() else (parsedate_to_datetime(v) - datetime.now(timezone.utc)).total_seconds() if v else 0
    except (TypeError, ValueError):
        s = 0
    return min(max(s, 0) or 6 * 2 ** attempt, 120)


def get(url, retry=(429, 503), **kw):
    """GET with per-host pacing and backoff on throttling: vendor portals (Siemens) answer 429,
    NVD answers 403/503. Every throttling answer is counted and shown on the running source."""
    host = urlsplit(url).netloc
    pace = hosts[host]
    for attempt in range(6):
        check_cancel()
        pace.before()
        r = client.get(url, **kw)
        if r.status_code not in retry or attempt == 5:
            if r.status_code in retry:
                msg = f"{host}: {r.status_code} anche dopo 6 tentativi, documento rimandato al prossimo sync"
            else:
                pace.success()
                msg = ""
            if msg:
                print(msg)
                if notify:
                    notify(msg)
            if r.status_code != 304:  # If-None-Match hit: httpx counts 304 as a redirect and would raise
                r.raise_for_status()
            return r
        wait = retry_after(r, attempt)
        pace.throttle(wait)
        msg = (f"{host} risponde {r.status_code} (troppe richieste): attesa {wait:.0f} s, tentativo {attempt + 2}/6, "
               f"ritmo ridotto a 1 richiesta ogni {pace.gap:.1f} s")
        print(msg)
        if notify:
            notify(msg)
        if cancel.wait(wait):
            check_cancel()  # stop also wakes a backoff sleep


def download_if_changed(url, etag=""):
    """(response, etag), or (None, etag) when the server answers 304 to If-None-Match."""
    r = get(url, headers={"If-None-Match": etag} if etag else {})
    if r.status_code == 304:
        return None, etag
    return r, r.headers.get("etag", "")


def pace_summary():
    """One line on the hosts used since the last reset, e.g. for the sync log."""
    out = []
    for h, p in hosts.items():
        if p.requests:
            s = f"{h}: {p.requests} richieste"
            if p.throttled:
                s += f", {p.throttled} rallentamenti (429/503), {p.waited:.0f} s di attesa, ritmo finale 1 ogni {p.gap:.1f} s"
            out.append(s)
    return "; ".join(out)
