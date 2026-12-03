"""
Pi-hole FTL API tests -- the form parser behind POST /api/teleporter.

A multipart body shorter than its boundary must not be scanned past the bytes
read, also when an earlier request on the same keep-alive connection left the
boundary in the parser's buffer.

Usage:
    pytest test/api/test_n_teleporter_form.py -v
"""

import http.client

import requests

BOUNDARY = "BOUNDARYP10AB"


def test_short_multipart_body_after_a_request_full_of_boundaries(api_session):
    """A multipart body shorter than its boundary is refused and FTL keeps running."""
    headers = {k: v for k, v in api_session.headers.items() if k == "X-FTL-SID"}
    filler = ("X" * 8 + BOUNDARY * 400)[:4096]
    conn = http.client.HTTPConnection("127.0.0.1", 80, timeout=10)
    try:
        conn.request("POST", "/api/teleporter", body=filler,
                     headers={**headers, "Content-Type": "application/x-www-form-urlencoded"})
        first = conn.getresponse()
        first.read()
        # Only the same connection reuses the same parser buffer
        assert not first.will_close, "FTL closed the connection after the first request"
        sock = conn.sock
        conn.request("POST", "/api/teleporter", body="AAA",
                     headers={**headers, "Content-Type": f"multipart/form-data; boundary={BOUNDARY}"})
        assert conn.sock is sock
        second = conn.getresponse()
        second.read()
        assert second.status == 400
    finally:
        conn.close()

    r = requests.get("http://127.0.0.1/api/auth", timeout=5)
    assert r.status_code in (200, 401)
