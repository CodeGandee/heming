"""Single-use, verified HTTPS connections for the manager's web providers."""

from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from concurrent.futures import Future

from .web_proxy import Proxy


class ProxyAuthenticationError(OSError):
    """The proxy explicitly rejected authentication."""


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


# getaddrinfo cannot be interrupted by a socket timeout. Bound outstanding
# resolver threads, including any still unwinding after their caller timed out.
_DNS_SLOTS = threading.BoundedSemaphore(32)


def _resolve(host: str, deadline: float) -> tuple[int, str]:
    result = Future[tuple[int, str]]()

    def lookup() -> None:
        try:
            addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            family, _, _, _, address = min(addresses, key=lambda item: item[0])
            result.set_result((family, str(address[0])))
        except (OSError, ValueError):
            result.set_exception(OSError())
        finally:
            _DNS_SLOTS.release()

    if not _DNS_SLOTS.acquire(timeout=_remaining(deadline)):
        raise TimeoutError
    # This thread can only return an address. It never owns a socket or secrets.
    try:
        threading.Thread(target=lookup, daemon=True).start()
    except RuntimeError:
        _DNS_SLOTS.release()
        raise OSError from None
    return result.result(timeout=_remaining(deadline))


def _negotiate(sock: socket.socket, proxy: Proxy, host: str, deadline: float) -> None:
    # Use the pinned connector layer because the high-level API opens its own
    # socket and loses the SOCKS authentication status on failure.
    from python_socks import ProxyType
    from python_socks._abc import SyncResolver, SyncSocketStream
    from python_socks._connectors.factory_sync import create_connector
    from python_socks._protocols.errors import ReplyError

    class Resolver(SyncResolver):
        def resolve(self, host: str, port: int = 0, family: int = 0) -> tuple[int, str]:
            return _resolve(host, deadline)

    class Stream(SyncSocketStream):
        # The connector reads the SOCKS method and optional auth replies as
        # separate two-byte frames. Other failures are connection failures.
        reads = 0

        def write_all(self, data: bytes) -> None:
            sock.settimeout(_remaining(deadline))
            sock.sendall(data)

        def _receive(self, size: int) -> bytes:
            sock.settimeout(_remaining(deadline))
            data = sock.recv(size)
            if not data:
                raise OSError
            return data

        def read_exact(self, n: int) -> bytes:
            data = bytearray()
            while len(data) < n:
                data.extend(self._receive(n - len(data)))
            self.reads += 1
            if (self.reads == 1 and data == b"\x05\xff") or (
                self.reads == 2 and len(data) == 2 and data[0] == 1 and data[1] != 0
            ):
                raise ProxyAuthenticationError
            return bytes(data)

        def read(self, max_bytes: int | None = None) -> bytes:
            # HTTP CONNECT's headers can be fragmented across TCP packets.
            limit = max_bytes or 65536
            data = bytearray()
            while b"\r\n\r\n" not in data:
                if len(data) >= limit:
                    raise OSError
                data.extend(self._receive(limit - len(data)))
            if not data.startswith((b"HTTP/1.1 ", b"HTTP/1.0 ")):
                raise OSError
            return bytes(data)

        def close(self) -> None:
            sock.close()

    http = proxy.scheme == "http"
    connector = create_connector(
        ProxyType.HTTP if http else ProxyType.SOCKS5,
        username=proxy.username,
        password=proxy.password,
        rdns=proxy.scheme != "socks5",
        resolver=Resolver(),
    )
    try:
        connector.connect(stream=Stream(), host=host, port=443)
    except ReplyError as exc:
        if http and exc.error_code == 407:
            raise ProxyAuthenticationError from None
        raise OSError from None
    except ValueError:
        # A malformed SOCKS bound-domain reply may fail UTF-8 decoding.
        raise OSError from None


class ProviderConnection(http.client.HTTPSConnection):
    """Open one direct or tunneled connection with the original HTTPS authority.

    Parameters
    ----------
    host
        Fixed provider API host.
    deadline
        Monotonic deadline shared by setup and request delivery.
    proxy
        Private route for this request, or None for direct access.
    """

    def __init__(self, host: str, deadline: float, proxy: Proxy | None):
        self._tls = ssl.create_default_context()
        self._tls.set_alpn_protocols(["http/1.1"])
        super().__init__(host, context=self._tls)
        self._deadline = deadline
        self._proxy = proxy
        self.auto_open = 0  # No implicit reconnect from HTTPConnection.send.

    def connect(self) -> None:
        """Open one socket and verify the server name before sending any HTTP data."""
        proxy = self._proxy
        host, port = (proxy.host, proxy.port) if proxy else (self.host, self.port)
        family, address = _resolve(host, self._deadline)
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(_remaining(self._deadline))
            sock.connect((address, port))
            if proxy is not None:
                _negotiate(sock, proxy, self.host, self._deadline)
            # The SSL handshake applies the socket timeout to the entire handshake.
            sock.settimeout(_remaining(self._deadline))
            self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)
