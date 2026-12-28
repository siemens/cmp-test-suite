# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest

from cryptography.hazmat.primitives import hashes
from pyasn1.codec.der import decoder
from pyasn1_alt_modules import rfc9480
from resources import cmputils
from resources.asn1utils import encode_to_der
from resources.certutils import parse_certificate
from resources.cmputils import (
    build_cert_conf,
    build_cert_conf_from_resp,
    get_cmp_message_type,
    patch_recipnonce,
    patch_sendernonce,
    patch_transaction_id,
    prepare_certstatus,
)
from resources.utils import load_and_decode_pem_file

from unit_tests.prepare_ca_response import build_ca_pki_message
from unit_tests.utils_for_test import de_and_encode_pkimessage


class TestBuildCertConf(unittest.TestCase):
    SHA512_OID = "2.16.840.1.101.3.4.2.3"

    def setUp(self):
        self.sender, self.recipient = "CN=Hans the Tester", "CN=Hans the Tester"
        self.ca_cert = parse_certificate(load_and_decode_pem_file("data/unittest/ca1_cert_ecdsa.pem"))
        self.cert = parse_certificate(load_and_decode_pem_file("data/unittest/ca2_cert_rsa.pem"))
        self.no_hash_alg_cert = parse_certificate(load_and_decode_pem_file("data/unittest/root_cert_ed25519.pem"))

    def test_build_cert_conf(self):
        """
        GIVEN a valid PKIMessage with a certConf body, which is build from an issued cert,
        from an CA Response
        WHEN the PKIMessage is encoded as DER.
        THEN the PKIMessage should be able to be decoded.
        """
        pki_message = cmputils.build_cert_conf(self.cert, cert_req_id=245)
        pki_msg = de_and_encode_pkimessage(pki_message)
        self.assertEqual(get_cmp_message_type(pki_msg), "certConf", "CMP message type should be 'certConf'.")

    def test_build_with_different_hash_alg(self):
        """
        GIVEN a valid PKIMessage with a certConf body, built from an issued cert with a specified
        hash algorithm and protocol version. With a certificate with hash algorithm sha256.
        WHEN the PKIMessage is encoded as DER using the SHA-512 hash algorithm and protocol version 3.
        THEN the PKIMessage should be able to be decoded, and should correctly identify as 'certConf'
        with the specified hash algorithm and protocol version.
        """
        pki_message = cmputils.build_cert_conf(self.cert, cert_req_id=0, hash_alg="sha512", pvno=3)
        pki_msg = de_and_encode_pkimessage(pki_message)
        self.assertEqual(get_cmp_message_type(pki_msg), "certConf", "CMP message type should be 'certConf'.")
        self.assertEqual(pki_msg["header"]["pvno"], 3, "Protocol version (pvno) should be set to 3.")
        self.assertEqual(str(pki_msg["body"]["certConf"][0]["hashAlg"]["algorithm"]), self.SHA512_OID)

        digest = hashes.Hash(hashes.SHA512())
        digest.update(encode_to_der(self.cert))
        expected_cert_hash = digest.finalize()
        self.assertEqual(
            pki_msg["body"]["certConf"][0]["certHash"],
            expected_cert_hash,
            "The certHash should match the SHA-512 hash of the certificate.",
        )

    def test_build_cert_conf_with_cert_with_no_hash_alg(self):
        """
        GIVEN a certificate lacking a specified hash algorithm. (was signed by Ed25519)
        WHEN attempting to build a PKIMessage with this certificate.
        THEN a ValueError should be raised, as the certificate cannot be hashed without a defined hash algorithm.
        """
        with self.assertRaises(ValueError):
            build_cert_conf(cert=self.no_hash_alg_cert, pvno=3, sender=self.sender, recipient=self.recipient)

    def test_build_cert_conf_with_cert_hash(self):
        """
        GIVEN a specified cert_hash value for use in a PKIMessage.
        WHEN building a certConf PKIMessage with the given cert_hash, SHA-512 hash algorithm, and protocol version 3.
        THEN the certConf body of the PKIMessage should contain the provided cert_hash value.
        """
        cert_hash = b"A" * 16
        pki_message = cmputils.build_cert_conf(cert_hash=cert_hash, cert_req_id=0, hash_alg="sha512", pvno=3)

        self.assertEqual(
            pki_message["body"]["certConf"][0]["certHash"],
            cert_hash,
            "The certHash should match the provided cert_hash value.",
        )
        self.assertEqual(str(pki_message["body"]["certConf"][0]["hashAlg"]["algorithm"]), self.SHA512_OID)

    def test_version2_digest_override_omits_hashalg(self):
        """
        GIVEN a certificate signed using SHA-256.
        WHEN building a CMP v2 certConf with an explicit SHA-512 digest for a negative test.
        THEN the CertStatus should omit the CMP v3 hashAlg field.
        """
        message = cmputils.build_cert_conf(self.cert, hash_alg="sha512", pvno=2)
        self.assertFalse(message["body"]["certConf"][0]["hashAlg"].isValue)

    def test_version2_default_digest_omits_hashalg(self):
        """
        GIVEN a certificate signed using SHA-256.
        WHEN building a CMP v2 certConf with the same SHA-256 digest.
        THEN the CertStatus should omit the CMP v3 hashAlg field.
        """
        message = cmputils.build_cert_conf(self.cert, hash_alg="sha256", pvno=2)
        self.assertFalse(message["body"]["certConf"][0]["hashAlg"].isValue)

    def test_build_cert_conf_with_cert_status(self):
        """
        GIVEN a prebuilt CertStatus containing a certHash and a SHA-512 hashAlg.
        WHEN building a CMP v3 certConf with that status and a different SHA-256 hash_alg argument.
        THEN the supplied certHash and SHA-512 hashAlg should be preserved.
        """
        cert_hash = b"A" * 16
        cert_status = prepare_certstatus(cert_hash=cert_hash, hash_alg="sha512")
        pki_message = cmputils.build_cert_conf(cert_status=cert_status, cert_req_id=0, hash_alg="sha256", pvno=3)
        self.assertEqual(str(pki_message["body"]["certConf"][0]["hashAlg"]["algorithm"]), self.SHA512_OID)

        self.assertEqual(
            pki_message["body"]["certConf"][0]["certHash"],
            cert_hash,
            "The certHash should match the provided cert_hash value.",
        )

    def test_build_cert_conf_with_no_cert_no_cert_hash_and_no_cert_status(self):
        """
        GIVEN no certificate, cert_hash, or cert_status provided, to build a
        WHEN attempting to build a `certConf` PKIMessage without any of these required values.
        THEN a ValueError should be raised, as at least one of these parameters is necessary.
        """
        with self.assertRaises(ValueError):
            cmputils.build_cert_conf()

    def test_build_cert_conf_from_resp(self):
        """
        GIVEN a valid PKIMessage with body, which is build from a valid CA Response.
        WHEN the certConf PKIMessage is built with the same `senderNonce` and recipNonce,
        THEN should the PKIMessage have the same values as the CA message.
        """
        ca_message = build_ca_pki_message(cert=self.cert)
        ca_message["extraCerts"].append(self.ca_cert)
        ca_message = patch_sendernonce(ca_message, sender_nonce=b"A" * 16)
        ca_message = patch_transaction_id(ca_message, new_id=b"B" * 16)
        ca_message = patch_recipnonce(ca_message, recip_nonce=b"C" * 16)
        pki_message = build_cert_conf_from_resp(ca_message=ca_message,
                                                sender=self.sender,
                                                recipient=self.recipient,
                                                use_fresh_nonce=False,
                                                )

        pki_msg = de_and_encode_pkimessage(pki_message)
        self.assertEqual(get_cmp_message_type(pki_msg), "certConf")
        self.assertEqual(pki_message["header"]["senderNonce"].asOctets(), b"C" * 16)
        self.assertEqual(pki_message["header"]["transactionID"].asOctets(), b"B" * 16)
        self.assertEqual(pki_message["header"]["recipNonce"].asOctets(), b"A" * 16)

    def test_build_cert_conf_from_resp_fresh_nonce(self):
        """
        GIVEN a valid PKIMessage with body, which is build from a valid CA Response.
        WHEN the certConf PKIMessage is built with a fresh nonce,
        THEN should the PKIMessage have the same values as the CA message and a fresh nonce.
        """
        ca_message = build_ca_pki_message(cert=self.cert)
        ca_message["extraCerts"].append(self.ca_cert)
        ca_message = patch_sendernonce(ca_message, sender_nonce=b"A" * 16)
        ca_message = patch_transaction_id(ca_message, new_id=b"B" * 16)
        ca_message = patch_recipnonce(ca_message, recip_nonce=b"C" * 16)
        pki_message = build_cert_conf_from_resp(ca_message=ca_message,
                                                sender=self.sender,
                                                recipient=self.recipient,
                                                use_fresh_nonce=True,
                                                )

        pki_msg = de_and_encode_pkimessage(pki_message)
        self.assertEqual(get_cmp_message_type(pki_msg), "certConf")
        self.assertNotEqual(pki_message["header"]["senderNonce"].asOctets(), b"C" * 16)
        self.assertEqual(pki_message["header"]["transactionID"].asOctets(), b"B" * 16)
        self.assertEqual(pki_message["header"]["recipNonce"].asOctets(), b"A" * 16)

    def test_build_cert_conf_from_resp_keeps_negative_cert_req_id(self):
        """
        GIVEN a valid certConf PKIMessage for a P10CR request.
        WHEN the certConf PKIMessage is built,
        THEN should the certificate confirmation message have the `certReqId` set to -1.
        """
        ca_message = build_ca_pki_message(cert=self.cert, cert_req_id=-1)
        ca_message["extraCerts"].append(self.ca_cert)
        ca_message = patch_sendernonce(ca_message, sender_nonce=b"A" * 16)
        ca_message = patch_transaction_id(ca_message, new_id=b"B" * 16)
        ca_message = patch_recipnonce(ca_message, recip_nonce=b"C" * 16)

        pki_message = build_cert_conf_from_resp(
            ca_message=ca_message,
            sender=self.sender,
            recipient=self.recipient,
        )

        self.assertEqual(int(pki_message["body"]["certConf"][0]["certReqId"]), -1)


if __name__ == "__main__":
    unittest.main()
