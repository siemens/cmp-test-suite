---
# SPDX-FileCopyrightText: Copyright 2024 Siemens AG
#
# SPDX-License-Identifier: Apache-2.0
name: python-unit-test-given-when-then
description: Write the docstring of a Python unit test as GIVEN, WHEN, THEN. Use when adding or changing a test in `unit_tests/`. Not for Robot Framework tests or for docstrings of library functions.
---

# GIVEN/WHEN/THEN docstrings for unit tests

Every `test_*` function in `unit_tests/` has a docstring with three steps, in this order:

- `GIVEN` the input or state that the test prepares.
- `WHEN` the one action under test. Name the function if that helps the reader.
- `THEN` the result that the assertions check.

Example from `unit_tests/test_asn1utils.py`:

```python
def test_get_asn1_value_as_string_bad_query(self):
    """
    GIVEN a pyasn1 object and a bad query
    WHEN get_asn1_value_as_string is called.
    THEN a ValueError exception is expected
    """
    with self.assertRaises(ValueError):
        asn1utils.get_asn1_value_as_string(self.asn1_object, "bad.query")
```

## Rules

- Write the keywords in capitals, each at the start of its own line. The opening `"""` stands alone on its line.
- A step may continue on the next line. Keep it to one sentence where possible.
- Be specific in `THEN`: "a `BadRequest` exception is raised", not "it works" or "an error is thrown".
- The docstring must match the code. Update it when the setup, the action or the assertions change.
- Test one behavior. If `WHEN` needs two unrelated actions, write two tests.
- Do not reformat the docstrings of tests that you do not otherwise change.

## Check

Run the tests that you changed, from the repository root:

```bash
PYTHONPATH=./resources python -m pytest unit_tests/test_asn1utils.py
```
