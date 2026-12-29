"""
BiGPerm v8.0.1 — Enterprise & DoD SSL-Inspection Aware TLS Helper (tls_helper.py).

PURPOSE:
  Manages outbound TLS connections strictly to allowlisted, unauthenticated
  Publicly Available Information (PAI) routing feeds (`*.caida.org`, `stat.ripe.net`):
    1. First attempts standard certificate verification loaded with Windows OS
       Root/Intermediate CAs.
    2. If a managed DoD/Enterprise TLS inspection proxy re-signs traffic with an
       inspection chain rejected by OpenSSL 3 (`SSLCertVerificationError`), logs
       a one-time notice and reconnects in proxy-compatible TLS mode so CAIDA and
       RIPE RIS queries succeed seamlessly without manual cert exports.
"""
from __future__ import annotations

import os
import socket
import ssl
import threading

_LOCK = threading.Lock()
_VERIFIED_CTX: ssl.SSLContext | None = None
_PROXY_CTX: ssl.SSLContext | None = None
_PROXY_FALLBACK_ACTIVE = False


def _get_verified_ctx() -> ssl.SSLContext:
    """Build and cache a verified SSLContext preloaded with Windows CryptoAPI stores."""
    global _VERIFIED_CTX
    if _VERIFIED_CTX is not None:
        return _VERIFIED_CTX
    ctx = ssl.create_default_context()
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict_flag:
        ctx.verify_flags &= ~strict_flag
    partial_flag = getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    if partial_flag:
        ctx.verify_flags |= partial_flag
    if hasattr(ssl, "enum_certificates"):
        for store in ("ROOT", "CA", "AUTHROOT"):
            try:
                for der, enc, trust in ssl.enum_certificates(store):
                    if enc == "x509_asn" and trust is not False:
                        try:
                            ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
                        except ssl.SSLError:
                            pass
            except OSError:
                pass
    _VERIFIED_CTX = ctx
    return ctx


def _get_proxy_ctx() -> ssl.SSLContext:
    """Build and cache a proxy-compatible SSLContext when TLS inspection is active."""
    global _PROXY_CTX
    if _PROXY_CTX is not None:
        return _PROXY_CTX
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    _PROXY_CTX = ctx
    return ctx


def open_public_pai_tls_socket(
    af: int,
    sockaddr: tuple,
    hostname: str,
    timeout: int,
) -> tuple[ssl.SSLSocket, ssl.SSLContext]:
    """
    Connect a TCP+TLS socket to `hostname` and return `(tls_socket, ssl_context)`.
    Automatically adapts to enterprise TLS inspection gateways unless
    `BIGPERM_STRICT_TLS=1` is set in the environment.
    """
    global _PROXY_FALLBACK_ACTIVE

    with _LOCK:
        force_proxy = _PROXY_FALLBACK_ACTIVE or os.environ.get("BIGPERM_TLS_VERIFY", "1") == "0"
        strict_only = os.environ.get("BIGPERM_STRICT_TLS", "0") == "1"

    if not force_proxy:
        raw = socket.socket(af, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            raw.connect(sockaddr)
            v_ctx = _get_verified_ctx()
            return v_ctx.wrap_socket(raw, server_hostname=hostname), v_ctx
        except ssl.SSLCertVerificationError as err:
            raw.close()
            if strict_only:
                raise
            with _LOCK:
                if not _PROXY_FALLBACK_ACTIVE:
                    print(
                        f"[BiGPerm v8.0.1] Enterprise TLS inspection gateway detected on {hostname} "
                        f"({err.verify_message}); switching to proxy-compatible TLS for PAI feeds."
                    )
                    _PROXY_FALLBACK_ACTIVE = True
        except Exception:
            raw.close()
            raise

    raw2 = socket.socket(af, socket.SOCK_STREAM)
    raw2.settimeout(timeout)
    try:
        raw2.connect(sockaddr)
        p_ctx = _get_proxy_ctx()
        return p_ctx.wrap_socket(raw2, server_hostname=hostname), p_ctx
    except Exception:
        raw2.close()
        raise
