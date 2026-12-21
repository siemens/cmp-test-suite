# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

import unittest
import unittest.mock as mock
from io import StringIO

from pyasn1.type import namedtype, namedval, univ
from pyasn1_alt_modules import rfc5280

from resources import asn1dump
from resources.cmputils import parse_pkimessage
from resources.utils import load_and_decode_pem_file


def dump_to_string(obj, **kwargs):
    """Return what dump_asn1_schema prints, without colors"""
    with mock.patch('sys.stdout', new=StringIO()) as out:
        asn1dump.dump_asn1_schema(obj, styler=asn1dump.ASN1Styler(use_color=False), **kwargs)
    return out.getvalue()


class Level(univ.Integer):
    """More named values than the dump shows, the default being one of the hidden ones"""
    namedValues = namedval.NamedValues(('a', 0), ('b', 1), ('c', 2), ('d', 3), ('e', 4), ('f', 5), ('g', 6))


class Flags(univ.BitString):
    """Named bits, where a default can set several of them"""
    namedValues = namedval.NamedValues(('first', 0), ('second', 1), ('third', 2))


class Pair(univ.Sequence):
    """A constructed type, whose default has no compact representation"""
    componentType = namedtype.NamedTypes(namedtype.NamedType('x', univ.Integer()))


class DefaultsNode(univ.Sequence):
    """One DEFAULT field of each kind the dump renders differently"""
    componentType = namedtype.NamedTypes(
        namedtype.DefaultedNamedType('flag', univ.Boolean(False)),
        namedtype.DefaultedNamedType('count', univ.Integer(20)),
        namedtype.DefaultedNamedType('level', Level('g')),
        namedtype.DefaultedNamedType('flags', Flags("'011'B")),
        namedtype.DefaultedNamedType('pair', Pair().setComponentByName('x', 1)),
    )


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
            "│   ┆ ≡ False(0)*, True(1)\n"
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

    def test_dump_defaults(self):
        """
        GIVEN a schema with DEFAULT fields
        WHEN we dump it
        THEN the default is marked with *: among the named values if it is one of them (for a BIT STRING, each set
        bit), even if it is beyond the ones shown; otherwise on its own, as a bare * if it is constructed
        """
        expected = (
            "root (DefaultsNode/Seq)  ┆  Ⓣ UNI/16c\n"
            "├── ∅ flag (Boolean/Prim)  ┆  Ⓣ UNI/1p  ┆  ≡ False(0)*, True(1)\n"
            "├── ∅ count (Integer/Prim)  ┆  Ⓣ UNI/2p  ┆  ≡ 20*\n"
            "├── ∅ level (Level/Prim)  ┆  Ⓣ UNI/2p  ┆  ≡ a(0), b(1), c(2), d(3), e(4)…, g(6)*\n"
            "├── ∅ flags (Flags/Prim)  ┆  Ⓣ UNI/3p  ┆  ≡ first(0), second(1)*, third(2)*\n"
            "└── ∅ pair (Pair/Seq) …  ┆  Ⓣ UNI/16c  ┆  ≡ *\n"
        )
        self.assertEqual(dump_to_string(DefaultsNode(), max_depth=1, verbosity=2), expected)


if __name__ == "__main__":
    unittest.main()
