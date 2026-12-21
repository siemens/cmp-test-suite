# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest
import unittest.mock as mock
from io import StringIO

from pyasn1_alt_modules import rfc5280

from resources import asn1dump
from resources.cmputils import parse_pkimessage
from resources.utils import load_and_decode_pem_file


def dump_to_string(obj, **kwargs):
    """Return what dump_asn1_schema prints, without colors"""
    with mock.patch('sys.stdout', new=StringIO()) as out:
        asn1dump.dump_asn1_schema(obj, styler=asn1dump.ASN1Styler(use_color=False), **kwargs)
    return out.getvalue()


class TestASN1Dump(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = load_and_decode_pem_file("data/cmp-sample-reject.pem")
        cls.asn1_object = parse_pkimessage(raw)

    def test_dump_asn1_schema(self):
        """Load a pyasn1 object, dump its schema and ensure no exceptions occurred."""
        # The dumper prints directly to stdout, so we suppress that here to keep
        # the output of unittest clean.
        with mock.patch('sys.stdout', new=StringIO()):
            asn1dump.dump_asn1_schema(self.asn1_object)

    def test_dump_choice(self):
        """
        GIVEN a CHOICE schema
        WHEN we dump it
        THEN it is labelled as a Choice, not as a Set (pyasn1's Choice is a subclass of Set)
        """
        self.assertIn("root (Time/Choice)", dump_to_string(rfc5280.Time()))

    def test_dump_tree_lines(self):
        """
        GIVEN a nested schema
        WHEN we dump it
        THEN siblings are joined by vertical lines that end at the last child of each parent
        """
        expected = (
            "root (SubjectPublicKeyInfo/Seq)  ┆  Ⓣ UNI/16c\n"
            "├── algorithm (AlgorithmIdentifier/Seq)  ┆  Ⓣ UNI/16c\n"
            "│   ├── algorithm (ObjectIdentifier/Prim)  ┆  Ⓣ UNI/6p\n"
            "│   └── ∅ parameters (Any/Prim)\n"
            "└── subjectPublicKey (BitString/Prim)  ┆  Ⓣ UNI/3p\n"
        )
        self.assertEqual(dump_to_string(rfc5280.SubjectPublicKeyInfo()), expected)

    def test_dump_tree_lines_with_wrapped_metadata(self):
        """
        GIVEN a schema whose metadata does not fit in max_line_len
        WHEN we dump it
        THEN the metadata goes on separate lines, which continue the vertical line of the parent
        """
        expected = (
            "root (Extension/Seq)  ┆  Ⓣ UNI/16c\n"
            "├── extnID (ObjectIdentifier/Prim)  ┆  Ⓣ UNI/6p\n"
            "├── ∅ critical (Boolean/Prim)\n"
            "│   ┆ Ⓣ UNI/1p\n"
            "│   ┆ ≡ False(0), True(1)\n"
            "│   ┆ § Allowed 0, 1\n"
            "└── extnValue (OctetString/Prim)  ┆  Ⓣ UNI/4p\n"
        )
        self.assertEqual(dump_to_string(rfc5280.Extension(), max_line_len=60), expected)

    def test_dump_cut_off_marker(self):
        """
        GIVEN a nested schema
        WHEN we dump it with a max_depth that cuts off some branches
        THEN nodes whose children are cut off are marked with an ellipsis, leaves are not
        """
        expected = (
            "root (SubjectPublicKeyInfo/Seq)  ┆  Ⓣ UNI/16c\n"
            "├── algorithm (AlgorithmIdentifier/Seq) …  ┆  Ⓣ UNI/16c\n"
            "└── subjectPublicKey (BitString/Prim)  ┆  Ⓣ UNI/3p\n"
        )
        self.assertEqual(dump_to_string(rfc5280.SubjectPublicKeyInfo(), max_depth=1), expected)


if __name__ == "__main__":
    unittest.main()
