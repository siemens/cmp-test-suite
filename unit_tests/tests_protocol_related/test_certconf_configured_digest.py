# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""A configured digest must not override RFC 9810 section 5.3.18 selection."""

import unittest

from pyasn1.codec.der import encoder

from resources import ca_ra_utils, cmputils, oid_mapping
from resources.certutils import parse_certificate
from resources.exceptions import BadCertId
from resources.utils import load_and_decode_pem_file


class TestCertConfConfiguredDigest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cert = parse_certificate(load_and_decode_pem_file("data/unittest/ca2_cert_rsa.pem"))

    def test_configured_digest_cannot_replace_wire_or_inferred_digest(self):
        for pvno, explicit in ((2, False), (3, False), (3, True)):
            with self.subTest(pvno=pvno, explicit=explicit):
                status = cmputils.prepare_certstatus(
                    cert_hash=oid_mapping.compute_hash("sha512", encoder.encode(self.cert)),
                    hash_alg="sha256" if explicit else None,
                )
                message = cmputils.build_cert_conf(cert_status=status, pvno=pvno)
                with self.assertRaisesRegex(BadCertId, "does not match"):
                    ca_ra_utils.build_pki_conf_from_cert_conf(
                        message, [self.cert], hash_alg="sha512", set_header_fields=False
                    )

    def test_matching_configured_digest_is_accepted(self):
        status = cmputils.prepare_certstatus(cert=self.cert, hash_alg="sha256")
        message = cmputils.build_cert_conf(cert_status=status, pvno=3)
        response = ca_ra_utils.build_pki_conf_from_cert_conf(
            message, [self.cert], hash_alg="sha256", set_header_fields=False
        )
        self.assertEqual(response["body"].getName(), "pkiconf")
