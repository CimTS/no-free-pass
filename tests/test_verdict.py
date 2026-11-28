# SPDX-License-Identifier: Apache-2.0
import pytest

from no_free_pass.verdict import Sample, classify, kills


def test_retained_nonzero_is_never_green():
    observation = Sample(1, {"regression": "assertion"})
    assert classify(observation) == "red"
    assert not kills(observation, observation, {"regression"})


@pytest.mark.parametrize(
    ("code", "cases", "expected"),
    [
        (0, {"one": "passed"}, "green"),
        (1, {"one": "assertion", "two": "passed"}, "red"),
        (0, {"one": "assertion"}, "unproven"),
        (1, {"one": "passed"}, "unproven"),
        (2, {"one": "assertion"}, "unproven"),
        (0, {}, "unproven"),
        (0, {"one": "skipped"}, "unproven"),
        (1, {"one": "assertion", "two": "error"}, "unproven"),
        (1, {"one": "unrun"}, "unproven"),
        (None, {"one": "passed"}, "unproven"),
    ],
)
def test_completed_result_required(code, cases, expected):
    assert classify(Sample(code, cases)) == expected


def test_mutant_must_reproduce_the_original_failure():
    base = Sample(1, {"one": "assertion", "two": "passed"})
    wrong = Sample(1, {"one": "passed", "two": "assertion"})
    assert not kills(base, wrong, set())
    assert kills(base, base, set())
    assert not kills(Sample(0, base.cases), base, set())
