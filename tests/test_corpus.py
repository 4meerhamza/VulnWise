"""The labeled corpus must keep giving the right answers."""

import pytest
from evaluate_corpus import evaluate

from vulnwise.core.engines.semgrep_engine import find_semgrep


@pytest.fixture(scope="module")
def scores():
    return evaluate()


def test_python(scores):
    assert scores["Python"]["missed"] == []
    assert scores["Python"]["false"] == []
    assert len(scores["Python"]["found"]) >= 38


@pytest.mark.skipif(not find_semgrep(), reason="Semgrep is not installed")
@pytest.mark.parametrize("language", ["JavaScript", "PHP"])
def test_other_languages(scores, language):
    assert scores[language]["missed"] == []
    assert scores[language]["false"] == []
    assert len(scores[language]["found"]) >= 14
