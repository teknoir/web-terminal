"""Security headers for every response of the app."""
import re

from tornado.web import OutputTransform

FRAME_ANCESTORS = "frame-ancestors 'none'"
OBJECT_SRC = "object-src 'none'"
BASE_URI = "base-uri 'self'"
_FA_RE = re.compile(r"^\s*frame-ancestors\b", re.IGNORECASE)
_OBJ_RE = re.compile(r"^\s*object-src\b", re.IGNORECASE)
_BASE_RE = re.compile(r"^\s*base-uri\b", re.IGNORECASE)


def merge_csp(values):
    """Merge framing and injection-hardening directives into existing CSP header values.

    An existing frame-ancestors directive is always replaced with frame-ancestors 'none'.
    object-src 'none' and base-uri 'self' are appended when absent.
    Returns the list of header values to send (one CSP header per input value,
    or a single new one if there was none).
    """
    if not values:
        return [f"{FRAME_ANCESTORS}; {OBJECT_SRC}; {BASE_URI}"]
    merged = []
    for value in values:
        directives = [d.strip() for d in value.split(';') if d.strip() and not _FA_RE.match(d)]
        directives.append(FRAME_ANCESTORS)
        if not any(_OBJ_RE.match(d) for d in directives):
            directives.append(OBJECT_SRC)
        if not any(_BASE_RE.match(d) for d in directives):
            directives.append(BASE_URI)
        merged.append('; '.join(directives))
    return merged


class FrameGuard(OutputTransform):
    """Tornado output transform: runs on every response, including errors and
    the websocket handshake (101), so no handler can forget the headers."""

    def __init__(self, request):
        pass

    def transform_first_chunk(self, status_code, headers, chunk, finishing):
        existing = headers.get_list('Content-Security-Policy')
        if existing:
            del headers['Content-Security-Policy']
        for value in merge_csp(existing):
            headers.add('Content-Security-Policy', value)
        headers['X-Frame-Options'] = 'DENY'
        headers['X-Content-Type-Options'] = 'nosniff'
        headers['Referrer-Policy'] = 'no-referrer'
        return status_code, headers, chunk

    def transform_chunk(self, chunk, finishing):
        return chunk


TRANSFORMS = [FrameGuard]
