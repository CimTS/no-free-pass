# SPDX-License-Identifier: Apache-2.0
"""The same assertion must distinguish the fix from its reversal."""

from collections import Counter
from dataclasses import dataclass, field


class Refusal(ValueError):
    """A reason suitable for a public receipt."""


class GuardFailure(Refusal):
    """A required safety control is unavailable or failed. Refuse; never run without it."""


@dataclass
class Sample:
    code: int | None
    cases: dict[str, str] = field(default_factory=dict)
    problem: str | None = None
    signals: dict[str, str] = field(default_factory=dict)

    def failures(self):
        return {case for case, result in self.cases.items() if result == "assertion"}

    def counts(self):
        return dict(sorted(Counter(self.cases.values()).items()))


def classify(sample):
    statuses = set(sample.cases.values())
    if sample.problem or not statuses or statuses - {"passed", "assertion"}:
        return "unproven"
    if sample.code == 0 and statuses == {"passed"}:
        return "green"
    if sample.code == 1 and "assertion" in statuses:
        return "red"
    return "unproven"


def kills(base, mutant, known):
    if (
        classify(base) != "red"
        or classify(mutant) != "red"
        or mutant.cases.keys() != base.cases.keys()
    ):
        return False
    failed = mutant.failures()
    return (
        bool(failed - known)
        and failed <= base.failures()
        and all(base.signals.get(key) == mutant.signals.get(key) for key in failed)
    )
