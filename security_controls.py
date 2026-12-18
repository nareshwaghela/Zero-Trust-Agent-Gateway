"""Runtime security controls for the educational gateway.

The in-memory limiter is per-process. Use a shared store (for example Redis)
behind a trusted proxy when running multiple workers or replicas.
"""
import ipaddress
import os
import socket
import threading
import time
from collections import defaultdict, deque
from urllib.parse import urlsplit, urlunsplit


class SlidingWindowRateLimiter:
    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int | None = None, window: int | None = None) -> bool:
        limit = limit if limit is not None else int(os.getenv("RATE_LIMIT_REQUESTS", "60"))
        window = window if window is not None else int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
        if limit < 1 or window < 1:
            raise ValueError("Rate-limit settings must be positive integers")

        now = time.monotonic()
        cutoff = now - window
        with self._lock:
            hits = self._hits[key]
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                return False
            hits.append(now)
            return True

    def reset(self):
        with self._lock:
            self._hits.clear()


def _is_public_address(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def validate_outbound_url(url: str, allowed_hosts: set[str] | None = None) -> str:
    """Validate a destination before an outbound HTTP request.

    Only HTTPS/443 destinations explicitly allowlisted by hostname are accepted.
    DNS answers must all be globally routable. Callers must also disable redirects
    or revalidate every redirect target, and enforce network-level egress rules.
    """
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("Invalid outbound URL")

    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid outbound URL") from exc

    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS outbound URLs are permitted")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("URL host is missing or contains credentials")
    if port not in (None, 443):
        raise ValueError("Only port 443 is permitted")
    if parsed.fragment:
        raise ValueError("URL fragments are not permitted")

    host = parsed.hostname.rstrip(".").lower()
    if not allowed_hosts:
        configured = os.getenv("OUTBOUND_ALLOWED_HOSTS", "")
        allowed_hosts = {item.strip().lower().rstrip(".") for item in configured.split(",") if item.strip()}
    normalized_allowlist = {item.lower().rstrip(".") for item in allowed_hosts}
    if host not in normalized_allowlist:
        raise ValueError("Outbound host is not allowlisted")

    try:
        literal = ipaddress.ip_address(host)
        addresses = [str(literal)]
    except ValueError:
        try:
            records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            addresses = sorted({record[4][0] for record in records})
        except OSError as exc:
            raise ValueError("Outbound host could not be resolved") from exc

    if not addresses or any(not _is_public_address(address) for address in addresses):
        raise ValueError("Outbound host resolves to a non-public address")

    netloc = host if ":" not in host else f"[{host}]"
    return urlunsplit(("https", netloc, parsed.path or "/", parsed.query, ""))
