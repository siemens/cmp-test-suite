# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest
from unittest.mock import Mock, patch

from pyasn1_alt_modules import rfc5280

from pq_logic.keys.abstract_pq import PQSignaturePublicKey
from pq_logic.keys.abstract_wrapper_keys import KEMPublicKey
from pq_logic.keys.composite_sig import CompositeSigPublicKey
from resources.asn1utils import asn1_names_to_bitstring
from resources.certutils import (
    parse_certificate,
    validate_certificate_openssl,
    validate_certificate_pkilint,
    validate_migration_certificate_key_usage,
)
from resources.utils import load_and_decode_pem_file


class TestCertUtils(unittest.TestCase):
    def test_load_certificate(self):
        """
        GIVEN a DER-encoded X509 certificate
        WHEN we try to parse it into a pyasn1 object
        THEN no errors will occur
        """
        raw = load_and_decode_pem_file("data/dummy-cert.pem")
        result = parse_certificate(raw)
        self.assertIsNotNone(result)

    def test_invalidate_broken_certificate(self):
        """
        GIVEN a problematic DER-encoded X509 certificate without a signature
        WHEN we try to validate it with OpenSSL and PKILint
        THEN exceptions will be thrown to signalize an error
        """
        raw = load_and_decode_pem_file("data/cert-nosig.pem")
        with self.assertRaises(Exception):
            validate_certificate_pkilint(raw)

        with self.assertRaises(Exception):
            validate_certificate_openssl(raw)

    def _validate_migration_usage(self, public_key, usage: str) -> None:
        """Check whether the given public-key type and key usage flags are compatible."""
        key_usage = asn1_names_to_bitstring(rfc5280.KeyUsage, usage)
        with (
            patch("resources.certutils.load_public_key_from_cert", return_value=public_key),
            patch(
                "resources.certutils.certextractutils.get_field_from_certificate",
                return_value=key_usage,
            ),
        ):
            validate_migration_certificate_key_usage(Mock())

    def test_migration_valid_pq_signature_key_usage(self):
        """
        GIVEN a certificate with a PQ signature public key and the digitalSignature key usage
        WHEN we validate the migration certificate key usage
        THEN it will succeed
        """
        public_key = Mock(spec=PQSignaturePublicKey)
        public_key.name = "ml-dsa-65"
        self.assertIsInstance(public_key, PQSignaturePublicKey)
        self._validate_migration_usage(public_key, "digitalSignature")

    def test_migration_valid_composite_signature_key_usage(self):
        """
        GIVEN a certificate with a composite signature public key and the digitalSignature key usage
        WHEN we validate the migration certificate key usage
        THEN it will succeed
        """
        public_key = Mock(spec=CompositeSigPublicKey)
        public_key.name = "composite-sig"
        self.assertIsInstance(public_key, CompositeSigPublicKey)
        self._validate_migration_usage(public_key, "digitalSignature")

    def test_migration_rejects_invalid_signature_key_usage(self):
        """
        GIVEN a certificate with a PQ or composite signature public key and a disallowed key usage
        WHEN we validate the migration certificate key usage
        THEN a ValueError will be raised
        """
        for key_type in (PQSignaturePublicKey, CompositeSigPublicKey):
            with self.subTest(key_type=key_type.__name__):
                public_key = Mock(spec=key_type)
                public_key.name = "test-signature"
                with self.assertRaisesRegex(ValueError, "post-quantum"):
                    self._validate_migration_usage(public_key, "keyEncipherment")

    def test_migration_kem_key_usage_is_unchanged(self):
        """
        GIVEN a certificate with a KEM public key
        WHEN we validate the migration certificate key usage with keyEncipherment and with digitalSignature
        THEN keyEncipherment will succeed and digitalSignature will raise a ValueError
        """
        public_key = Mock(spec=KEMPublicKey)
        self.assertIsInstance(public_key, KEMPublicKey)
        self._validate_migration_usage(public_key, "keyEncipherment")
        with self.assertRaisesRegex(ValueError, "ML-KEM keyUsage"):
            self._validate_migration_usage(public_key, "digitalSignature")

    def test_migration_rejects_unsupported_public_key_type(self):
        """
        GIVEN a certificate with a public key that is neither a signature-key family nor a KEM key
        WHEN we validate the migration certificate key usage
        THEN a ValueError will be raised for an unsupported public key type
        """
        with self.assertRaisesRegex(ValueError, "Unsupported public key type"):
            self._validate_migration_usage(object(), "digitalSignature")
