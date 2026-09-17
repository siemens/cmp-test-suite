# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Utility for TCP transport of CMP messages."""

import socket
import struct

from robot.api.deco import keyword


@keyword(name="Exchange Data With CA Over TCP")
def exchange_data_with_ca_over_tcp(payload: bytes, url: str, default_port: int = 829, timeout: int = 30) -> bytes:  # noqa: D417
    """Send a DER-encoded PKIMessage over a plain TCP connection and return the DER-encoded reply.

    The framing is that of RFC 2510 section 5.2, the only specification of CMP over TCP: a 4-byte
    big-endian length counting everything that follows it, then the flag octet, then the value, the
    flag being 0x00 for a message carrying a PKIMessage. RFC 4210 dropped the transport section and
    RFC 6712 describes HTTP only, so nothing newer defines this framing.

    Arguments:
    ---------
    - `payload` (bytes): DER-encoded PKIMessage to send.
    - `url` (str): Target as ``host`` or ``host:port``.
    - `default_port` (int): Port to send data to, if not given in the url. Defaults to 829, as in RFC 2510.
    - `timeout` (int): Socket timeout, to prevent a non-responsive server from blocking us forever.

    Returns:
    -------
    - The raw DER-encoded response bytes.

    Examples:
    --------
    | ${response}= | Exchange Data With CA Over TCP | ${payload} | test.example.com |
    | ${response}= | Exchange Data With CA Over TCP | ${payload} | test.example.com:829 |

    """
    if ":" in url:
        host, port_str = url.rsplit(":", 1)
        port = int(port_str)
    else:
        host = url
        port = default_port

    pki_msg = b"\x00"  # RFC 2510 5.2 flag to say that the payload is a PKIMessage
    message = struct.pack("!I", len(payload) + 1) + pki_msg + payload

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(message)

        # Read the 4-byte length prefix of the response first
        length_bytes = _recv_exact(sock, 4)
        response_length = struct.unpack("!I", length_bytes)[0]

        response = _recv_exact(sock, response_length)

    if not response.startswith(pki_msg):
        raise ValueError(f"Expected pkiMsg flag 00, got {response[:1].hex() or 'nothing'}")
    return response[1:]


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes from a socket."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError(f"Connection closed after {len(buf)} of {n} expected bytes")
        buf.extend(chunk)
    return bytes(buf)
