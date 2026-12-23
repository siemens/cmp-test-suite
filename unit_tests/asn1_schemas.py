# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Minimal pyasn1 schemas for unit tests that need small, CMP-independent structures."""

from pyasn1.type import constraint, namedtype, tag, univ


class BasicNode(univ.Sequence):
    """Minimal data structure to play with"""
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('id', univ.Integer()),
        namedtype.NamedType('dido', univ.Integer()),
        namedtype.OptionalNamedType('data', univ.OctetString())
    )

class ConstrainedNode(univ.Sequence):
    """A bit more sophisticated, with constraints for value ranges and value sizes"""
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('id', univ.Integer()),
        namedtype.NamedType('dido', univ.Integer().subtype(
            subtypeSpec=constraint.ValueRangeConstraint(1, 10)
        )),
        namedtype.OptionalNamedType('data', univ.OctetString().subtype(
            subtypeSpec=constraint.ValueSizeConstraint(1, 20)
        ))
    )

class TaggedNode(univ.Sequence):
    """A simple structure to be used inside another one"""
    componentType = namedtype.NamedTypes(
        # Context tag 0
        namedtype.NamedType('id', univ.Integer().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 0)
        )),
        # Context tag 1
        namedtype.OptionalNamedType('data', univ.OctetString().subtype(
            implicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatSimple, 1)
        ))
    )

class ComplexSchema(univ.Sequence):
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('version', univ.Integer()),
        # Nested structure with its own tagging context
        namedtype.NamedType('meta', TaggedNode().subtype(
            explicitTag=tag.Tag(tag.tagClassContext, tag.tagFormatConstructed, 2)
        ))
    )

class DefaultNode(univ.Sequence):
    """Minimal structure with a DEFAULT field, which DER omits when it holds the default value"""
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('id', univ.Integer()),
        namedtype.DefaultedNamedType('flag', univ.Boolean(False))
    )

class ListNode(univ.Sequence):
    """Minimal structure with a SEQUENCE OF primitives and a SEQUENCE OF structures"""
    componentType = namedtype.NamedTypes(
        namedtype.NamedType('names', univ.SequenceOf(univ.OctetString())),
        namedtype.NamedType('nodes', univ.SequenceOf(BasicNode()))
    )
