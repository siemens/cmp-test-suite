# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""RSA-PSS digest selection per RFC 4055 section 3.1 and RFC 4056 section 2."""

import unittest

from pyasn1.codec.der import encoder
from pyasn1.error import PyAsn1Error
from pyasn1.type import univ
from pyasn1_alt_modules import rfc8017, rfc9480, rfc9481

from resources.oid_mapping import get_digest_hash_alg_from_alg_id, sha_alg_name_to_oid


class TestPssDigestParameters(unittest.TestCase):
    def setUp(self):
        self.algorithm = rfc9480.AlgorithmIdentifier()
        self.algorithm["algorithm"] = rfc9481.id_RSASSA_PSS

    def test_encoded_digest_is_used(self):
        """The hashAlgorithm parameter determines the digest, not the PSS OID."""
        for digest in ("sha256", "sha384", "sha512"):
            with self.subTest(digest=digest):
                parameters = rfc8017.RSASSA_PSS_params()
                parameters["hashAlgorithm"]["algorithm"] = sha_alg_name_to_oid(digest)
                self.algorithm["parameters"] = encoder.encode(parameters)
                self.assertEqual(get_digest_hash_alg_from_alg_id(self.algorithm), digest)

    def test_decoded_digest_is_used(self):
        """Certificate builders can retain the decoded ASN.1 parameter object."""
        for digest in ("sha256", "sha384", "sha512"):
            with self.subTest(digest=digest):
                parameters = rfc8017.RSASSA_PSS_params()
                parameters["hashAlgorithm"]["algorithm"] = sha_alg_name_to_oid(digest)
                self.algorithm["parameters"] = parameters
                self.assertEqual(get_digest_hash_alg_from_alg_id(self.algorithm), digest)

    def test_empty_parameters_use_sha1_default(self):
        self.algorithm["parameters"] = b"\x30\x00"
        self.assertEqual(get_digest_hash_alg_from_alg_id(self.algorithm), "sha1")

    def test_absent_parameters_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "parameters must be present"):
            get_digest_hash_alg_from_alg_id(self.algorithm)

    def test_trailing_parameters_are_rejected(self):
        self.algorithm["parameters"] = b"\x30\x00\x00"
        with self.assertRaisesRegex(ValueError, "Trailing data"):
            get_digest_hash_alg_from_alg_id(self.algorithm)

    def test_malformed_parameters_are_rejected(self):
        self.algorithm["parameters"] = b"\x05\x00"
        with self.assertRaises(PyAsn1Error):
            get_digest_hash_alg_from_alg_id(self.algorithm)

    def test_unknown_digest_is_rejected(self):
        parameters = rfc8017.RSASSA_PSS_params()
        parameters["hashAlgorithm"]["algorithm"] = univ.ObjectIdentifier("1.2.3.4")
        self.algorithm["parameters"] = encoder.encode(parameters)
        with self.assertRaises(ValueError):
            get_digest_hash_alg_from_alg_id(self.algorithm)
