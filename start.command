#!/bin/bash
# Install the user's local build. Installation authority remains in hook setup.
set -euo pipefail
umask 077

fail() { printf 'Ody 준비를 중단했습니다: %s\n' "$*" >&2; exit 1; }
plain_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
plain_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
prepare_directory() {
    if [ -e "$1" ] || [ -L "$1" ]; then
        plain_directory "$1" || fail "일반 폴더가 아닌 경로입니다: $1"
    else
        mkdir "$1"
    fi
}

[ "$#" -eq 0 ] || fail '이 명령은 인자를 받지 않습니다. 설치할 폴더의 start.command를 실행해 주세요.'
[ ! -L "${BASH_SOURCE[0]}" ] || fail '바로가기 대신 설치할 폴더의 start.command를 실행해 주세요.'
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
for marker in Cargo.toml Cargo.lock starter.md 'JOB_CYCLE_FLOW.md' \
    apps/ody-bootstrap/Cargo.toml systems/project-system/Cargo.toml \
    skills/link.py skills/ody_skills/SKILL.md; do
    if [ "$marker" = 'JOB_CYCLE_FLOW.md' ] && \
        [ ! -e "$root/$marker" ] && [ ! -L "$root/$marker" ]; then
        marker=WORKFLOW.md
    fi
    plain_file "$root/$marker" || fail "시스템 소스 파일이 없거나 올바르지 않습니다: $marker"
done
for utility in git cargo rustc python3 shasum cc sed od tr; do
    command -v "$utility" >/dev/null || fail "필수 명령을 설치해 주세요: $utility"
done
if [ "$(uname -s)" = Linux ]; then
    command -v sha256sum >/dev/null || fail '필수 명령을 설치해 주세요: sha256sum'
fi
git --version >/dev/null || fail 'Git 설치를 먼저 완료해 주세요.'
if ! command -v codex >/dev/null; then
    [ -f /Applications/Codex.app/Contents/Info.plist ] || \
        [ -f "$HOME/Applications/Codex.app/Contents/Info.plist" ] || \
        fail 'Codex 앱 또는 CLI를 먼저 설치해 주세요: https://developers.openai.com/codex/'
fi

prepare_directory "$root/target"
prepare_directory "$root/target/release"
binary="$root/target/release/ody"
if [ -e "$binary" ] || [ -L "$binary" ]; then
    plain_file "$binary" || fail "일반 파일이 아닌 경로입니다: $binary"
fi
printf '이 PC에서 Ody 소스를 빌드합니다. 첫 실행은 의존성 다운로드가 필요할 수 있습니다.\n'
binary=$(python3 - "$root" <<'PY'
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

root = Path(sys.argv[1])
target = root / "target"
try:
    with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as output:
        result = subprocess.run([
            "cargo", "build", "--release", "--locked", "-p", "ody-bootstrap", "--bin", "ody",
            "--message-format=json-render-diagnostics", "--manifest-path", str(root / "Cargo.toml"),
            "--target-dir", str(target),
        ], cwd=root, stdout=output)
        if result.returncode:
            sys.exit(result.returncode)
        output.seek(0)
        outputs = set()
        for line in output:
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(message, dict) or message.get("reason") != "compiler-artifact":
                continue
            metadata = message.get("target", {})
            if (not isinstance(metadata, dict) or metadata.get("name") != "ody"
                    or metadata.get("kind") != ["bin"] or not message.get("executable")):
                continue
            path = Path(message["executable"])
            if not path.is_absolute() or not path.is_relative_to(target) or ".." in path.parts:
                raise ValueError("Cargo 실행파일이 현재 빌드 폴더 밖에 있습니다.")
            current = target
            for part in path.relative_to(target).parts:
                current = current / part
                info = current.lstat()
                if ((current == path and not stat.S_ISREG(info.st_mode))
                        or (current != path and not stat.S_ISDIR(info.st_mode))):
                    raise ValueError("빌드한 실행파일 경로가 올바르지 않습니다.")
            if not path.is_file() or not os.access(path, os.X_OK):
                raise ValueError("빌드한 실행파일을 확인할 수 없습니다.")
            outputs.add(path)
        if len(outputs) != 1:
            raise ValueError("Cargo의 실제 실행파일 출력을 하나로 확인할 수 없습니다.")
        print(outputs.pop())
except (OSError, ValueError, TypeError) as error:
    print(str(error), file=sys.stderr)
    sys.exit(1)
PY
) || \
    fail '빌드에 실패했습니다. Rust 1.88 이상과 C 컴파일러 설치를 확인해 주세요. 기존 설치 설정은 변경하지 않았습니다.'
plain_file "$binary" && [ -x "$binary" ] || fail '빌드한 실행파일을 확인할 수 없습니다.'

# Register standard Codex skills without rewriting user skills or MCP configuration.
python3 "$root/skills/link.py" || fail 'Codex 스킬 연결을 준비하지 못했습니다. 기존 항목을 보존한 상태로 오류를 확인해 주세요.'

# A source download gets its own repository instead of borrowing a surrounding one.
if [ ! -e "$root/.git" ] && [ ! -L "$root/.git" ]; then
    git -C "$root" init --quiet
fi
git_root=$(git -C "$root" rev-parse --show-toplevel) || fail '현재 폴더의 Git 저장소를 확인할 수 없습니다.'
[ "$(cd -- "$git_root" && pwd -P)" = "$root" ] || fail '소스 폴더와 Git 저장소의 루트가 다릅니다.'
prepare_directory "$root/.xavi"

# Hooks require a separate product repository. An empty area or the unchanged
# release document templates can be initialized; existing user work is preserved.
prepare_directory "$root/project"
if [ ! -e "$root/project/.git" ] && [ ! -L "$root/project/.git" ]; then
    if ! python3 - "$root" <<'PY'
import hashlib
import json
from pathlib import Path
import stat
import sys


def plain_file(path):
    metadata = path.lstat()
    return stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1


def initial_project():
    root = Path(sys.argv[1])
    project = root / "project"
    entries = {path.name for path in project.iterdir()}
    if not entries:
        return True
    if entries != {"doc"}:
        return False
    documents = project / "doc"
    if not stat.S_ISDIR(documents.lstat().st_mode):
        return False
    names = {
        "starter.md", "ender.md", "00_base_code_structrue.md", "01_full_implementation_plan.md",
        "02_recent_changes.md", "03_defects_and_cases.md", "03_case_history.md",
        "04_next_session_work.md", "05_read_before_path_that.md",
    }
    if {path.name for path in documents.iterdir()} != names:
        return False
    manifest = root / "distribution/source-manifest.json"
    if not plain_file(manifest):
        return False
    hashes = json.loads(manifest.read_text())["files"]
    return all(plain_file(documents / name)
               and hashes["project/doc/" + name] == hashlib.sha256((documents / name).read_bytes()).hexdigest()
               for name in names)


try:
    valid = initial_project()
except (OSError, ValueError, KeyError, TypeError):
    valid = False
sys.exit(0 if valid else 1)
PY
    then
        fail 'project 폴더에 기존 파일이 있지만 독립 Git 저장소가 없습니다. 기존 자료의 연결 상태를 먼저 확인해 주세요.'
    fi
    git -C "$root/project" init --quiet
fi
plain_directory "$root/project/.git" || fail 'project 폴더에는 독립 Git 저장소가 필요합니다.'
project_git_root=$(git -C "$root/project" rev-parse --show-toplevel)
[ "$(cd -- "$project_git_root" && pwd -P)" = "$root/project" ] || fail 'project 폴더의 Git 루트가 다릅니다.'

status=$("$binary" hook status --repo-root "$root") || fail '기존 설치 정보를 확인할 수 없습니다. 기존 영수증이나 기록을 삭제하지 말고 오류를 확인해 주세요.'
installation=$(printf '%s\n' "$status" | sed -n 's/.*"installation_id":"\([0-9a-f]\{64\}\)".*/\1/p')
if [ -z "$installation" ]; then
    [[ "$status" == *'"installation_id":null'* ]] || fail '설치 ID를 확인할 수 없습니다.'
    installation=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
fi
[[ "$installation" =~ ^[0-9a-f]{64}$ ]] || fail '설치 ID를 준비하지 못했습니다.'
plan=$("$binary" hook setup-plan --repo-root "$root" --installation-id "$installation") || \
    fail '현재 설치에서 갱신 계획을 만들 수 없습니다. 기존 설정과 실행 기록을 보존한 상태로 오류를 확인해 주세요.'
candidate=$(printf '%s\n' "$plan" | sed -n 's/.*"candidate_sha256":"\([0-9a-f]\{64\}\)".*/\1/p')
[[ "$candidate" =~ ^[0-9a-f]{64}$ ]] || fail '설치기가 반환한 후보를 확인할 수 없습니다.'
result=$("$binary" hook setup --repo-root "$root" --installation-id "$installation" --candidate-sha256 "$candidate") || \
    fail '설치가 완료되지 않았습니다. 기존 자료를 삭제하거나 훅 설정을 임의로 끄지 말고 오류를 확인해 주세요.'
status=$("$binary" hook status --repo-root "$root")
[[ "$status" == *'"configured":true'* ]] || fail '설치 후 훅 상태를 확인하지 못했습니다.'
printf 'Ody 설치와 훅 설정 검사가 완료되었습니다.\n'
if [[ "$result" == *'"fresh_session_required":true'* ]]; then
    printf 'Codex에서 이 폴더를 신뢰한 뒤 새 세션을 열어 주세요. 실제 훅 적재와 첫 응답은 그 세션에서 확인해야 합니다.\n'
elif [[ "$result" == *'"status":"payload_updated"'* ]]; then
    printf '업데이트한 실행파일은 다음 훅 호출부터 사용됩니다.\n'
else
    printf '기존 설치와 연결을 유지했습니다.\n'
fi
