# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Use the existing CMP digest policy consistently; see RFC 9810 section 5.3.18."""

import unittest

from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc9480, rfc9481

from resources import cmputils, oid_mapping
from resources.certutils import parse_certificate
from resources.utils import load_and_decode_pem_file


class TestCertConfDigestDefaults(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert = parse_certificate(load_and_decode_pem_file("data/unittest/ca2_cert_rsa.pem"))

    def test_implicit_signature_digests(self):
        defaults = [(rfc9481.id_Ed25519, "sha512"), (rfc9481.id_Ed448, "shake256")]
        defaults += [(univ.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{i}"), "sha512") for i in range(17, 20)]
        defaults += [
            (univ.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{i}"), digest)
            for i, digest in zip(
                range(20, 32),
                ["sha256"] * 2 + ["sha512"] * 4 + ["shake128"] * 2 + ["shake256"] * 4,
            )
        ]
        for oid, digest in defaults:
            with self.subTest(oid=str(oid)):
                cert = decoder.decode(encoder.encode(self.cert), asn1Spec=rfc9480.CMPCertificate())[0]
                # These fixtures exercise digest selection, not signature verification.
                for algorithm in (cert["signatureAlgorithm"], cert["tbsCertificate"]["signature"]):
                    algorithm["algorithm"] = oid
                    algorithm["parameters"] = univ.noValue
                expected = oid_mapping.compute_hash(digest, encoder.encode(cert))
                self.assertEqual(cmputils.calculate_cert_hash(cert), expected)
                status = cmputils.prepare_certstatus(cert=cert)
                self.assertEqual(status["certHash"].asOctets(), expected)
                self.assertFalse(status["hashAlg"].isValue)

    def test_different_hash_uses_a_different_digest(self):
        cert = parse_certificate(load_and_decode_pem_file("data/unittest/root_cert_ed25519.pem"))
        expected = oid_mapping.compute_hash("sha256", encoder.encode(cert))
        self.assertEqual(cmputils.calculate_cert_hash(cert, different_hash=True), expected)
        status = cmputils.prepare_certstatus(cert=cert, different_hash=True)
        self.assertEqual(status["certHash"].asOctets(), expected)
        self.assertEqual(status["hashAlg"]["algorithm"], oid_mapping.sha_alg_name_to_oid("sha256"))

    def test_explicit_digest_is_preserved(self):
        expected = oid_mapping.compute_hash("sha384", encoder.encode(self.cert))
        self.assertEqual(cmputils.calculate_cert_hash(self.cert, hash_alg="sha384"), expected)
        status = cmputils.prepare_certstatus(cert=self.cert, hash_alg="sha384")
        self.assertEqual(status["certHash"].asOctets(), expected)
