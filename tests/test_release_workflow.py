# -*- coding: utf-8 -*-
"""release.yml 的 GitHub Release 步骤：stub gh 在 bash -eo pipefail 下实跑脚本本体，
PEP 440 预发布（a / b / rc / dev）带 --prerelease，正式版不带；已存在条目的分支只 upload。"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

_WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "release.yml"
_STEP_NAME = "- name: Create GitHub Release"
_REPO = "wop-platform/wop-python-sdk"
_GH_STUB = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$GH_CALLS"
[ "$1 $2" = "release view" ] && exit "${GH_VIEW_EXIT:-1}"
exit 0
"""
_DIST_ENTRY = "dist/a.whl"


def _release_step_script() -> str:
    lines = _WORKFLOW.read_text(encoding="utf-8").splitlines()
    step_at = next(i for i, line in enumerate(lines) if line.strip() == _STEP_NAME)
    run_at = next(i for i in range(step_at, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run_at]) - len(lines[run_at].lstrip())
    block = []
    for line in lines[run_at + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        block.append(line[indent + 2:])
    return "\n".join(block) + "\n"


def _write_executable(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


@pytest.fixture
def release_env(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (tmp_path / "dist").mkdir()
    (tmp_path / _DIST_ENTRY).write_bytes(b"")
    calls = tmp_path / "gh-calls.txt"
    _write_executable(bin_dir / "gh", _GH_STUB)
    _write_executable(bin_dir / "python", f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
    env = {
        **os.environ,
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "GH_CALLS": str(calls),
        "GITHUB_REPOSITORY": _REPO,
    }
    return tmp_path, env, calls


def _run_step(tmp_path, env, calls, tag, view_exit):
    env = {**env, "GITHUB_REF_NAME": tag, "GH_VIEW_EXIT": str(view_exit)}
    script = tmp_path / "release-step.sh"
    script.write_text(_release_step_script(), encoding="utf-8")
    subprocess.run(
        ["bash", "-eo", "pipefail", str(script)],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return [line.split() for line in calls.read_text(encoding="utf-8").splitlines()]


class TestCreateBranch:
    @pytest.mark.parametrize("tag", ["v0.3.0rc2", "v0.3.0a1", "v0.3.0b2", "v0.3.0.dev1"])
    def test_prerelease_tag_creates_with_prerelease(self, release_env, tag):
        calls = _run_step(*release_env, tag=tag, view_exit=1)
        assert calls[0][:3] == ["release", "view", tag]
        assert calls[1][:5] == ["release", "create", tag, "-R", _REPO]
        assert calls[1][5:8] == ["--title", "wop-python-sdk", tag[1:]]
        assert "--generate-notes" in calls[1]
        assert "--prerelease" in calls[1]
        assert calls[1][-1] == _DIST_ENTRY

    @pytest.mark.parametrize("tag", ["v0.3.0", "v1.2.3", "v0.3.0.post1"])
    def test_stable_tag_creates_without_prerelease(self, release_env, tag):
        calls = _run_step(*release_env, tag=tag, view_exit=1)
        create = calls[1]
        assert create[:5] == ["release", "create", tag, "-R", _REPO]
        assert "--prerelease" not in create
        assert create[-1] == _DIST_ENTRY


class TestExistingReleaseBranch:
    @pytest.mark.parametrize("tag", ["v0.3.0rc2", "v0.3.0"])
    def test_existing_release_only_uploads_assets(self, release_env, tag):
        calls = _run_step(*release_env, tag=tag, view_exit=0)
        assert calls == [
            ["release", "view", tag, "-R", _REPO],
            ["release", "upload", tag, "-R", _REPO, _DIST_ENTRY, "--clobber"],
        ]
