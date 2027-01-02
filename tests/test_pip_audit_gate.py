"""pip-audit のゲートが、監査できなかった依存を「0 件」で合格にしないことを見る。

ワークフローの中のスクリプトを取り出し、pip-audit だけ偽物に替えて、そのまま動かす。
"""
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

WORKFLOW = (Path(__file__).resolve().parent.parent / ".github/workflows/pip-audit.yml").read_text(encoding="utf-8")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="CI（Linux）で動くスクリプト")

CLEAN = {"dependencies": [{"name": "a", "version": "1.0", "vulns": []}]}
VULN = {"dependencies": [{"name": "a", "version": "1.0", "vulns": [{"id": "CVE-2099-0001", "fix_versions": []}]}]}


def _block(pattern):
    m = re.search(pattern, WORKFLOW, re.S)
    assert m, pattern
    return textwrap.dedent(m.group(1))


def _audit(tmp_path, files, report, **env):
    """report=None は、pip-audit が結果を返さなかった時。"""
    repo, bindir = tmp_path / "repo", tmp_path / "bin"
    bindir.mkdir()
    for name, body in files.items():
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    fake = bindir / "pip-audit"
    fake.write_text("#!/bin/sh\n" + ("echo boom >&2; exit 1\n" if report is None
                                     else f"cat <<'EOF'\n{json.dumps(report)}\nEOF\n"), encoding="utf-8")
    fake.chmod(0o755)
    return subprocess.run([sys.executable, "-"], input=_block(r"<<'AUDIT_EOF'\n(.*?)\n\s*AUDIT_EOF"), cwd=repo,
                          capture_output=True, text=True, timeout=60,
                          env={**os.environ, "PYTHONUTF8": "1", "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", **env})


@pytest.mark.skipif(sys.version_info < (3, 11), reason="ワークフローの Python（3.12）で使う tomllib が無い")
@pytest.mark.parametrize("files,report,code,text", [
    ({"requirements.txt": "a==1.0\n"}, CLEAN, 0, "監査クリア"),
    ({"requirements.txt": "a==1.0\n"}, VULN, 1, "脆弱性 1 件検出"),
    ({"requirements.txt": "a>=1.0\n"}, None, 1, "監査できなかった依存 1 件"),
    ({"pyproject.toml": '[project]\nname = "x"\ndependencies = ["a"]\n'}, None, 1, "監査できなかった依存 1 件"),
    ({"pyproject.toml": '[dependency-groups]\ndev = ["a"]\n'}, CLEAN, 1, "pip-audit が読めない宣言"),
    ({"requirements.txt": "a==1.0\n", "uv.lock": "x\n"}, CLEAN, 1, "監査できなかった依存 1 件"),
    ({"pyproject.toml": "[tool.ruff]\nline-length = 100\n"}, None, 0, "監査クリア"),
])
def test_audit_result(tmp_path, files, report, code, text):
    r = _audit(tmp_path, files, report)
    assert r.returncode == code and text in r.stdout, r.stdout + r.stderr
    assert ("監査クリア" in r.stdout) == (code == 0)


@pytest.mark.skipif(sys.version_info < (3, 11), reason="ワークフローの Python（3.12）で使う tomllib が無い")
def test_unreachable_database_is_not_a_pass(tmp_path):
    dead = "http://127.0.0.1:9"  # 固定した版は OSV に問い合わせるので、そこも落とす
    r = _audit(tmp_path, {"requirements.txt": "a==1.0\n"}, None,
               HTTPS_PROXY=dead, https_proxy=dead, NO_PROXY="", no_proxy="")
    assert r.returncode != 0 and "監査クリア" not in r.stdout


@pytest.mark.parametrize("changed,want", [
    ("requirements.txt", "true"), (".pip-audit-ignore", "true"), (".github/workflows/pip-audit.yml", "true"),
    ("知らない名前", "true"), ("validator.py", "false"), ("docs/index.html", "false"), (None, "true"),
])
def test_audit_is_skipped_only_when_no_dependency_changed(tmp_path, changed, want):
    repo, out = tmp_path / "repo", tmp_path / "out"
    repo.mkdir()

    def commit(name):
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x\n", encoding="utf-8")
        for args in (["add", "-A"], ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "x"]):
            subprocess.run(["git", *args], cwd=repo, check=True)

    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    commit("README.md")
    if changed:  # None は、比べる親が無い時
        commit(changed)
    subprocess.run(["bash", "-e", "-c", _block(r"id: scope\n        run: \|\n(.*?)\n      - uses:")], cwd=repo, check=True,
                   env={**os.environ, "GITHUB_EVENT_NAME": "pull_request", "GITHUB_OUTPUT": str(out)})
    assert out.read_text(encoding="utf-8").strip() == f"audit={want}"
