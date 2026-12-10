# SPDX-License-Identifier: Apache-2.0
"""CertConf regressions for RFC 9810 section 5.3.18 and RSA-PSS parameters."""

import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import NameOID
from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc9480, rfc9481

from resources import ca_ra_utils, cmputils, oid_mapping
from resources.exceptions import BadCertId


class TestCertConfHashRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        # An existing test key keeps the generated fixtures reproducible.
        cls.key = serialization.load_pem_private_key((root / "data/keys/private-key-rsa.pem").read_bytes(), None)
        cls.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CertConf regression CA")])
        cls.cert = cls.certificate(hashes.SHA256())

    @classmethod
    def certificate(cls, digest, pss=False):
        builder = (
            x509.CertificateBuilder()
            .subject_name(cls.name)
            .issuer_name(cls.name)
            .public_key(cls.key.public_key())
            .serial_number(1)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2035, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        )
        options = {}
        if pss:
            options["rsa_padding"] = padding.PSS(mgf=padding.MGF1(digest), salt_length=digest.digest_size)
        certificate = builder.sign(cls.key, digest, **options)
        return decoder.decode(certificate.public_bytes(serialization.Encoding.DER), asn1Spec=rfc9480.CMPCertificate())[
            0
        ]

    def test_explicit_digest_is_transmitted(self):
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha512", pvno=3)
        status = message["body"]["certConf"][0]
        self.assertEqual(str(status["hashAlg"]["algorithm"]), "2.16.840.1.101.3.4.2.3")
        response = ca_ra_utils.build_pki_conf_from_cert_conf(message, [self.cert], set_header_fields=False)
        self.assertEqual(response["body"].getName(), "pkiconf")

    def test_nondefault_digest_requires_version3(self):
        with self.assertRaises(ValueError):
            cmputils.build_cert_conf(cert=self.cert, hash_alg="sha512", pvno=2)

    def test_version2_default_digest_does_not_need_hashalg(self):
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha256", pvno=2)
        self.assertFalse(message["body"]["certConf"][0]["hashAlg"].isValue)

    def test_configuration_cannot_replace_wire_digest(self):
        message = cmputils.build_cert_conf(cert=self.cert, hash_alg="sha256", pvno=3)
        message["body"]["certConf"][0]["certHash"] = oid_mapping.compute_hash("sha512", encoder.encode(self.cert))
        with self.assertRaises(BadCertId):
            ca_ra_utils.build_pki_conf_from_cert_conf(message, [self.cert], hash_alg="sha512", set_header_fields=False)

    def test_all_pure_pqc_signature_defaults(self):
        defaults = [(17, "sha512"), (18, "sha512"), (19, "sha512")]
        defaults += [
            (
                number,
                "sha256" if number < 22 else "sha512" if number < 26 else "shake128" if number < 28 else "shake256",
            )
            for number in range(20, 32)
        ]
        for number, digest in defaults:
            with self.subTest(oid=number):
                fixture = decoder.decode(encoder.encode(self.cert), asn1Spec=rfc9480.CMPCertificate())[0]
                # These fixtures test OID inference, not PQC signature validation.
                fixture["signatureAlgorithm"]["algorithm"] = univ.ObjectIdentifier(f"2.16.840.1.101.3.4.3.{number}")
                self.assertEqual(
                    cmputils.calculate_cert_hash(fixture), oid_mapping.compute_hash(digest, encoder.encode(fixture))
                )

    def test_pss_uses_signature_parameters(self):
        for digest in [hashes.SHA256(), hashes.SHA384(), hashes.SHA512()]:
            with self.subTest(hash=digest.name):
                cert = self.certificate(digest, pss=True)
                self.assertEqual(
                    cmputils.calculate_cert_hash(cert), oid_mapping.compute_hash(digest.name, encoder.encode(cert))
                )
                self.assertEqual(oid_mapping.get_digest_hash_alg_from_alg_id(cert["signatureAlgorithm"]), digest.name)

    def test_pss_default_hash_is_sha1(self):
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        algorithm["parameters"] = b"\x30\x00"
        self.assertEqual(oid_mapping.get_digest_hash_alg_from_alg_id(algorithm), "sha1")

    def test_pss_rejects_absent_or_trailing_parameters(self):
        algorithm = rfc9480.AlgorithmIdentifier()
        algorithm["algorithm"] = rfc9481.id_RSASSA_PSS
        with self.assertRaises(ValueError):
            oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)
        algorithm["parameters"] = b"\x30\x00\x00"
        with self.assertRaises(ValueError):
            oid_mapping.get_digest_hash_alg_from_alg_id(algorithm)

    def test_oob_hash_roundtrip_and_tampering(self):
        oob = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        # This test isolates hash/CertId handling from certificate profile lint.
        with patch.object(ca_ra_utils.certutils, "validate_certificate_pkilint", return_value=None):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)
            oob["hashVal"] = univ.BitString.fromOctetString(b"\x00" * 32)
            with self.assertRaises(ValueError):
                ca_ra_utils.validate_oob_cert_hash(self.cert, oob)

    def test_oob_certid_is_optional(self):
        oob = rfc9480.OOBCertHash()
        oob["hashAlg"]["algorithm"] = univ.ObjectIdentifier("2.16.840.1.101.3.4.2.1")
        oob["hashVal"] = univ.BitString.fromOctetString(oid_mapping.compute_hash("sha256", encoder.encode(self.cert)))
        with patch.object(ca_ra_utils.certutils, "validate_certificate_pkilint", return_value=None):
            ca_ra_utils.validate_oob_cert_hash(self.cert, oob)
