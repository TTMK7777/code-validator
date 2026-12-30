"""必須チェックにする workflow が、どの PR でも必ず結果を返す形かを見る。"""
import re
from pathlib import Path

import pytest

WF = Path(__file__).resolve().parent.parent / ".github" / "workflows"
FILTER = re.compile(r"^\s+paths(-ignore)?:", re.M)


@pytest.mark.parametrize("name", ["ci.yml", "codeql.yml", "pip-audit.yml"])
def test_required_workflow_runs_on_every_pull_request(name):
    on = (WF / name).read_text(encoding="utf-8").split("\njobs:")[0]
    assert re.search(r"^  pull_request:", on, re.M)
    assert not FILTER.search(on), f"{name}: paths で絞ると、対象外の PR で必須チェックが出ない"


def test_filter_pattern_catches_the_old_form():
    assert FILTER.search('  pull_request:\n    paths:\n      - "**/requirements*.txt"\n')
