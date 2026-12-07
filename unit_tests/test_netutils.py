# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for the direct TCP transport of CMP messages."""

import socket
import struct
import threading
import unittest

from resources import netutils


def _serve_one_exchange(reply: bytes, truncate: bool = False) -> tuple[str, list[bytes]]:
    """Serve one RFC 2510 section 5.2 exchange from a loopback port.

    The reply is sent one octet at a time, so the transport has to reassemble it from fragments.
    With `truncate` only the first octets of it are sent and the connection is closed, as a CA that
    dies mid-reply would.

    Returns the address to connect to, and a list the request lands in as the octets on the wire.
    """
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    requests: list[bytes] = []

    def serve() -> None:
        with listener:
            connection, _ = listener.accept()
            with connection:
                header = connection.recv(4)
                value = b""
                while len(value) < struct.unpack("!I", header)[0]:
                    value += connection.recv(4096)
                requests.append(header + value)
                framed = struct.pack("!I", len(reply) + 1) + b"\x00" + reply
                for index in range(6 if truncate else len(framed)):
                    connection.sendall(framed[index : index + 1])

    threading.Thread(target=serve, daemon=True).start()
    return f"127.0.0.1:{listener.getsockname()[1]}", requests


class TestExchangeDataWithCaOverTcp(unittest.TestCase):
    def test_exchange_is_framed_as_rfc_2510(self):
        """
        GIVEN a peer listening for CMP over TCP
        WHEN a message is exchanged with it
        THEN the peer receives the message behind a pkiMsg flag and a length covering both
        AND the reply is returned with its framing stripped
        """
        address, requests = _serve_one_exchange(b"the-reply")

        response = netutils.exchange_data_with_ca_over_tcp(b"the-request", address)

        self.assertEqual([struct.pack("!I", 1 + len(b"the-request")) + b"\x00the-request"], requests)
        self.assertEqual(b"the-reply", response)

    def test_connection_closed_mid_reply_is_reported(self):
        """
        GIVEN a peer closing the connection before the length it announced has been sent
        WHEN a message is exchanged with it
        THEN the truncated reply is reported instead of short data being handed back
        """
        address, _ = _serve_one_exchange(b"x" * 100, truncate=True)

        with self.assertRaises(ConnectionError):
            netutils.exchange_data_with_ca_over_tcp(b"the-request", address)
