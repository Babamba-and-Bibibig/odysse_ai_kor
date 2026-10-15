#!/usr/bin/env python3
"""Link local SKILL.md packages into Codex's standard repository skill directory."""

from pathlib import Path
import os
import sys


def link_skills(root: Path) -> tuple[list[str], list[str]]:
    root = root.resolve()
    directory = root / ".agents" / "skills"
    for parent in (directory.parent, directory):
        if (parent.exists() or parent.is_symlink()) and not parent.is_dir():
            raise ValueError(f"기존 비디렉터리 항목을 보존했습니다: {parent}")
    packages = sorted(path for path in (root / "skills").iterdir()
                      if path.is_dir() and (path / "SKILL.md").is_file())
    directory.mkdir(parents=True, exist_ok=True)
    linked, conflicts = [], []
    for package in packages:
        destination = directory / package.name
        if os.path.lexists(destination):
            if destination.resolve() != package.resolve():
                conflicts.append(package.name)
            continue
        destination.symlink_to(os.path.relpath(package, directory.resolve()), target_is_directory=True)
        linked.append(package.name)
    return linked, conflicts


def main() -> int:
    try:
        linked, conflicts = link_skills(Path(__file__).resolve().parent.parent)
    except (OSError, ValueError) as error:
        print(f"스킬 연결을 중단했습니다: {error}", file=sys.stderr)
        return 1
    print(f"Codex 스킬 링크 {len(linked)}개를 추가했습니다. 기존 항목과 MCP 설정은 보존했습니다.")
    for name in conflicts:
        print(f"기존 .agents/skills/{name} 항목을 보존했습니다. 둘 다 연결하려면 로컬 스킬 폴더 이름을 바꾸세요.",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
