# SPDX-FileCopyrightText: Copyright 2026 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0

"""Clone pyasn1 schemas with deliberate relaxations, so that payloads violating the original schema can be encoded."""

from pyasn1.type import constraint, namedtype, univ


def clone_schema(obj, prefix="Mutated", remove_constraints=False,  # noqa D417 undocumented-param
                 everything_optional=False, substitutions=None, current_path=""):
    """Return an empty instance of a recursively cloned schema of `obj`, with the requested relaxations applied.

    Arguments:
    ---------
        - `obj`: The pyasn1 object whose schema is cloned; its values are not copied, see `project_values`.
        - `prefix`: Prepended to the name of every cloned class, so mutants are recognizable in dumps.
        - `remove_constraints`: Drop value and size constraints, so out-of-range values can be set.
        - `everything_optional`: Mark every mandatory component as optional, so it can be left out when encoding.
        - `substitutions`: Maps an asn1path to `(new_type, keep_tag)`, replacing the type of that component. With
          `keep_tag` the new type takes over the original component's tags, otherwise it keeps its own.
        - `current_path`: The asn1path of `obj`, used while recursing; top-level callers leave it empty.

    """
    substitutions = substitutions or {}
    original_cls = obj.__class__
    new_class_name = f"{prefix}{original_cls.__name__}"

    new_components = None
    if hasattr(obj, 'componentType'):
        orig_ct = obj.componentType
        if isinstance(orig_ct, namedtype.NamedTypes):
            temp_components = []
            for i in range(len(orig_ct)):
                nt = orig_ct[i]
                name = nt.getName()

                # Construct the full asn1path for this component
                path = f"{current_path}.{name}" if current_path else name


                if path in substitutions:  # Path-based match found
                    new_type, keep_tag = substitutions[path]
                    if keep_tag:
                        cloned_inner = new_type.clone(tagSet=nt.getType().tagSet)  # change type, keep old tags
                    else:
                        cloned_inner = new_type.clone()  # change type, update tags

                else:
                    # Recurse, passing the current path deeper
                    cloned_inner = clone_schema(
                        nt.getType(), prefix, remove_constraints,
                        everything_optional, substitutions, path
                    )

                # A DEFAULT field must stay defaulted and keep its default value, otherwise DER would start
                # encoding values that equal the default (e.g. Extension.critical=FALSE).
                if nt.isDefaulted:
                    cloned_inner = cloned_inner.clone(nt.getType())
                target_cls = namedtype.OptionalNamedType if everything_optional and not nt.isDefaulted else nt.__class__
                temp_components.append(target_cls(name, cloned_inner))
            new_components = namedtype.NamedTypes(*temp_components)

        # Handle SequenceOf/SetOf (path remains the same for elements)
        elif orig_ct is not None:
            new_components = clone_schema(
                orig_ct, prefix, remove_constraints,
                everything_optional, substitutions, current_path
            )

    MutantClass = type(new_class_name, (original_cls,), {
        'componentType': new_components,
        'tagSet': obj.tagSet,
        # Taken from the instance, so that constraints added via .subtype() survive.
        'subtypeSpec': constraint.ConstraintsIntersection() if remove_constraints else obj.subtypeSpec,
    })

    return MutantClass()


def project_values(source, target):
    """Recursively copy values from source to target."""
    # Base Case: If source is a primitive leaf
    if not hasattr(source, 'componentType') or source.componentType is None:
        return source  # Return the value to be set by the parent

    # Recursive Case: Source is a container
    if isinstance(source, (univ.Sequence, univ.Set, univ.Choice)):
        for name in source:
            if not source.getComponentByName(name).isValue:
                continue

            source_item = source.getComponentByName(name)
            target_item = target.getComponentByName(name)

            if hasattr(source_item, 'componentType') and source_item.componentType is not None:
                # Recurse into nested constructed types
                project_values(source_item, target_item)
            else:
                # Direct assignment for primitives
                target.setComponentByName(name, source_item)

    elif isinstance(source, (univ.SequenceOf, univ.SetOf)):
        for i in range(len(source)):
            # Ensure target has enough slots
            if len(target) <= i:
                # Let pyasn1 create the slot: for types declaring a legacy sizeSpec (e.g. rfc5280's
                # RelativeDistinguishedName), a clone() of the component type is rejected as tag-incompatible.
                target.setComponentByPosition(i)
            if hasattr(source[i], 'componentType') and source[i].componentType is not None:
                project_values(source[i], target[i])
            else:
                target.setComponentByPosition(i, source[i])

    return target
