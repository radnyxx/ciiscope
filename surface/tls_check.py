"""TLS checks for the target. Returns (title, severity, evidence, fix) tuples."""
import socket
import ssl
import warnings
from urllib.parse import urlparse

TRUST_TITLE = "Untrusted or invalid TLS certificate"


def _handshake(host, port, context):
    with socket.create_connection((host, port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version()


def check_tls(url):
    u = urlparse(url)
    if u.scheme != "https":
        return [("Site served over plain HTTP", "low", "The target URL uses http://",
                 "Serve the site over HTTPS only. A localhost lab may not need this.")]
    host, port, out = u.hostname, u.port or 443, []
    try:
        _handshake(host, port, ssl.create_default_context())
    except ssl.SSLCertVerificationError as exc:
        out.append((TRUST_TITLE, "medium", exc.verify_message,
                    "Use a certificate from a trusted authority that matches the host name."))
    except OSError:
        pass
    for name, version in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ctx.maximum_version = version
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")      # let this client offer the old version
            _handshake(host, port, ctx)
        except (OSError, ValueError):
            continue                                    # refused, or this Python cannot offer it
        out.append(("Server accepts " + name, "medium", "A %s handshake succeeded" % name,
                    "Allow only TLS 1.2 and TLS 1.3."))
    return out
