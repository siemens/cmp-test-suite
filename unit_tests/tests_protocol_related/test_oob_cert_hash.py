# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""OOBCertHash round trips and validation per RFC 9810 section 5.2.5."""

import unittest
from unittest.mock import patch

from pyasn1.codec.der import decoder, encoder
from pyasn1.type import univ
from pyasn1_alt_modules import rfc9480

from resources import ca_ra_utils, oid_mapping
from resources.certutils import parse_certificate
from resources.utils import load_and_decode_pem_file


class TestOobCertHash(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert = parse_certificate(load_and_decode_pem_file("data/unittest/root_cert_ed25519.pem"))

    def setUp(self):
        # Keep profile lint separate from hash/CertId checks; self-signature verification stays real.
        lint = patch.object(ca_ra_utils.certutils, "validate_certificate_pkilint")
        self.lint = lint.start()
        self.addCleanup(lint.stop)

    def test_roundtrip_hashes_certificate_der(self):
        value = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        decoded, rest = decoder.decode(encoder.encode(value), asn1Spec=rfc9480.OOBCertHash())
        self.assertEqual(rest, b"")
        expected = oid_mapping.compute_hash("sha256", encoder.encode(self.cert))
        self.assertEqual(decoded["hashVal"].asOctets(), expected)
        self.assertEqual(decoded["certId"]["issuer"].getName(), "directoryName")
        ca_ra_utils.validate_oob_cert_hash(self.cert, decoded)
        self.lint.assert_called_once_with(self.cert)

    def test_certid_is_optional(self):
        value = rfc9480.OOBCertHash()
        value["hashAlg"]["algorithm"] = oid_mapping.sha_alg_name_to_oid("sha256")
        value["hashVal"] = univ.BitString.fromOctetString(
            oid_mapping.compute_hash("sha256", encoder.encode(self.cert))
        )
        ca_ra_utils.validate_oob_cert_hash(self.cert, value)

    def test_incorrect_hash_is_rejected(self):
        value = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        value["hashVal"] = univ.BitString.fromOctetString(b"\x00" * 32)
        with self.assertRaisesRegex(ValueError, "Invalid OOB cert hash"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, value)

    def test_incorrect_serial_is_rejected(self):
        value = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        value["certId"]["serialNumber"] = int(value["certId"]["serialNumber"]) + 1
        with self.assertRaisesRegex(ValueError, "Invalid OOB cert serial number"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, value)

    def test_incorrect_issuer_is_rejected(self):
        value = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        other = parse_certificate(load_and_decode_pem_file("data/unittest/ca2_cert_rsa.pem"))
        value["certId"]["issuer"]["directoryName"]["rdnSequence"] = other["tbsCertificate"]["issuer"]["rdnSequence"]
        with self.assertRaisesRegex(ValueError, "Invalid OOB cert issuer"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, value)

    def test_non_directory_issuer_is_rejected(self):
        value = ca_ra_utils.prepare_oob_cert_hash(self.cert)
        value["certId"]["issuer"]["uniformResourceIdentifier"] = "https://ca.example.com"
        with self.assertRaisesRegex(ValueError, "Invalid OOB cert issuer"):
            ca_ra_utils.validate_oob_cert_hash(self.cert, value)
