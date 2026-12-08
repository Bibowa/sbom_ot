"""Vulnerability feeds: download and parse each source format into plain dicts (no database access).
http.py is the shared client (pacing, backoff, stop); one module per format."""
