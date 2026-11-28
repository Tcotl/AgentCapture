"""Destination and transport policy for site cloning.

Cloning fetches whatever an administrator points it at, follows the target's
redirects and then every asset the page references — so the fetcher needs the
same rules as any other outbound HTTP client:

* TLS certificates are verified. The caller may opt out per clone for a
  self-signed intranet site.
* Loopback, link-local (which is where cloud metadata services live) and
  every other non-routable range are refused, hostnames included, on the
  first request and on every redirect in between. RFC 1918 intranets stay
  allowed: an internal portal is a regular decoy source.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
from urllib.parse import urlsplit
from urllib.request import HTTPHandler, HTTPSHandler, OpenerDirector
from urllib.request import build_opener as _build_opener

from app.core.config import get_settings

_ALLOWED_PRIVATE_V4 = tuple(
    ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SITE_LOCAL_V6 = ipaddress.ip_network("fec0::/10")
# Reserved for benchmarking, never routed: a DNS answer from this range is the
# synthetic address a proxy's "fake-ip" DNS hands out for every name.
_FAKE_IP_RANGE = ipaddress.ip_network("198.18.0.0/15")
# Names that resolve to a cloud metadata service wherever the lookup runs.
_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "metadata.tencentyun.com", "instance-data"}
)

REFUSED_MESSAGE = "克隆目标被拒绝：不允许访问回环、链路本地或云元数据地址"


class BlockedTargetError(ValueError):
    """A request aimed at a refused destination."""


def ip_blocked(value, *, from_dns: bool = False) -> bool:
    """Whether an address (or its textual form) may not be fetched.

    ``from_dns`` marks an address a resolver answered with, as opposed to one
    written in the URL: only then is a fake-ip address tolerated."""
    ip = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(str(value))
    if ip.version == 6:
        # forms that tunnel an IPv4 address: judge by the embedded address
        embedded = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if embedded is None and ip in _NAT64:
            embedded = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            ip = embedded
        elif ip in _SITE_LOCAL_V6:
            return True
    if ip.version == 4 and any(ip in net for net in _ALLOWED_PRIVATE_V4):
        return False
    if from_dns and ip.version == 4 and ip in _FAKE_IP_RANGE:
        return False
    # is_global alone lets multicast through
    return not ip.is_global or bool(ip.is_multicast)


def target_blocked(url: str) -> bool:
    """Whether *url* points at a refused destination.

    A hostname is resolved and every answer is checked. A name that does not
    resolve is not refused here — the request itself fails on it."""
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return True
    if parts.scheme not in ("http", "https") or not host:
        return True
    name = host.rstrip(".").lower()
    if name in _METADATA_HOSTS:
        return True
    try:
        literal = ipaddress.ip_address(name)
    except ValueError:
        literal = None
    if literal is not None:
        return ip_blocked(literal)
    try:
        lookup = name if name.isascii() else name.encode("idna").decode("ascii")
        answers = socket.getaddrinfo(lookup, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    return any(ip_blocked(answer[4][0], from_dns=True) for answer in answers)


def ssl_context(*, insecure_tls: bool = False) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if insecure_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


class _GuardedHTTPHandler(HTTPHandler):
    def http_open(self, req):
        if target_blocked(req.full_url):
            raise BlockedTargetError(REFUSED_MESSAGE)
        return super().http_open(req)


class _GuardedHTTPSHandler(HTTPSHandler):
    def https_open(self, req):
        if target_blocked(req.full_url):
            raise BlockedTargetError(REFUSED_MESSAGE)
        return super().https_open(req)


def build_opener(*, insecure_tls: bool = False) -> OpenerDirector:
    """``urllib`` opener whose every request — redirects included — is
    checked against :func:`target_blocked` right before it connects."""
    context = ssl_context(insecure_tls=insecure_tls)
    return _build_opener(_GuardedHTTPHandler(), _GuardedHTTPSHandler(context=context))


def chromium_no_sandbox() -> bool:
    return bool(get_settings().chromium_no_sandbox)
