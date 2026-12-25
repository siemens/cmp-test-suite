# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from resources.ca_ra_utils import build_ip_cmp_message, prepare_encr_cert_from_request
from resources.certbuildutils import build_certificate, prepare_ski_extension
from resources.cmputils import prepare_cert_req_msg
from resources.extra_issuing_logic import validate_kemri_rid_for_encrypted_cert
from resources.keyutils import generate_key, load_private_key_from_file


class TestValidateKemriRidForEncryptedCert(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.ca_key = load_private_key_from_file("data/keys/private-key-ed25519.pem")
        cls.ca_cert, _ = build_certificate(cls.ca_key, "CN=CA")
        cls.key = generate_key("ml-kem-768")
        # A SubjectKeyIdentifier that is not the SHA-1 of the key, which RFC 5280 allows.
        cls.cert = cls._build_cert(prepare_ski_extension(cls.key, critical=False, invalid_ski=True))

    @classmethod
    def _build_cert(cls, extension=None):
        cert, _ = build_certificate(
            cls.key, "CN=EE", ca_key=cls.ca_key, ca_cert=cls.ca_cert, extensions=[extension] if extension else None
        )
        return cert

    def _build_ip(self, cert):
        cert_req_msg = prepare_cert_req_msg(self.key, "CN=EE")
        enc_cert = prepare_encr_cert_from_request(cert_req_msg, None, self.ca_cert, None, new_ee_cert=cert)
        return build_ip_cmp_message(enc_cert=enc_cert)[0]

    def test_ski_of_the_certificate(self):
        """
        GIVEN an encrypted certificate whose SubjectKeyIdentifier is not the SHA-1 of its key.
        WHEN the `rid` is validated against the certificate.
        THEN it is accepted.
        """
        validate_kemri_rid_for_encrypted_cert(self._build_ip(self.cert), cert=self.cert)

    def test_issuer_and_serial_number(self):
        """
        GIVEN an encrypted certificate without a SubjectKeyIdentifier extension.
        WHEN the `rid`, an issuerAndSerialNumber, is validated against the certificate.
        THEN it is accepted.
        """
        cert = self._build_cert()
        validate_kemri_rid_for_encrypted_cert(self._build_ip(cert), cert=cert)

    def test_another_certificate(self):
        """
        GIVEN an encrypted certificate.
        WHEN the `rid` is validated against another certificate.
        THEN a ValueError is raised.
        """
        other = self._build_cert(prepare_ski_extension(self.key, critical=False))
        with self.assertRaises(ValueError):
            validate_kemri_rid_for_encrypted_cert(self._build_ip(self.cert), cert=other)
