#!/usr/bin/env python3
"""공개 API 한 번 조회와 짧은 보고; 모델 호출·계정 접근·백그라운드 반복 없음."""
import argparse
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import subprocess
import time

SITE = "https://codex-resets.com/"
API = SITE + "api/v1/status"
KST = timezone(timedelta(hours=9))
ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / ".xavi/tools/codex-reset-report"


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp requires a string")
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.tzinfo is None:
        raise ValueError("timestamp requires a timezone")
    return result


def date_text(value):
    return value.astimezone(KST).strftime("%m/%d %H:%M KST")


def summarize(payload, now):
    data = payload["data"]
    scheduled = data.get("scheduled_reset")
    if scheduled:
        kind = "적립형 " if scheduled["reset_type"] == "banked" else ""
        due = scheduled.get("scheduled_for")
        if not due:
            result = f"{kind}리셋 예고 있음 · 시각 미정"
        elif timestamp(due) > now:
            result = f"{kind}리셋 예고: {date_text(timestamp(due))}까지"
        else:
            result = f"예고 시각 {date_text(timestamp(due))} 경과 · 완료 미확인"
    elif (watch := data.get("active_watch")) and timestamp(watch["expires_at"]) > now:
        window = " ".join(watch["forecast_window"].split())[:100]
        chance = watch.get("reset_chance_percent")
        result = f"사이트 전망: {window}" + (f" · {chance}%" if chance is not None else "")
    else:
        stats = data["stats"]
        last, interval = stats.get("last_reset_at"), stats.get("avg_interval_days")
        if last and isinstance(interval, (int, float)) and 0 < interval < 365:
            estimate = timestamp(last) + timedelta(days=interval)
            result = (f"공지 없음 · 단순 평균 추정 {date_text(estimate)} 전후(낮은 신뢰)"
                      if estimate > now else "공지 없음 · 평균 주기 경과, 다음 날짜 추정 어려움")
        else:
            result = "공지 없음 · 날짜 추정 근거 부족"
    generated = timestamp(payload["meta"]["generated_at"])
    if now - generated > timedelta(hours=2):
        result += f" · 자료 시각 {date_text(generated)}"
    return f"Codex 공용 리셋 | {result} | {SITE}"


def fetch():
    result = subprocess.run(
        ["/usr/bin/curl", "-fsS", "--max-time", "8", "--max-filesize", "65536", API],
        capture_output=True, check=True, timeout=10,
    )
    return json.loads(result.stdout)


def read_json(path):
    try:
        value = json.loads(path.read_text())
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False) + "\n")
    temporary.replace(path)


def report(now, loader=fetch):
    try:
        return summarize(loader(), now)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError,
            subprocess.SubprocessError):
        return f"Codex 공용 리셋 | 조회 실패 · 이번 시각의 예측 없음 | {SITE}"


def on_activity(directory, now, loader=fetch):
    if read_json(directory / "config.json").get("enabled") is not True:
        return None
    with (directory / "activity.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None
        hour = int(now.timestamp()) // 3600
        state = read_json(directory / "state.json")
        if isinstance(state.get("hour"), int) and state["hour"] >= hour:
            return None
        # Claim before requesting, so simultaneous hooks and failures do not repeat the request.
        state = {"hour": hour, "checked_at": now.isoformat(), "report": None}
        write_json(directory / "state.json", state)
        state["report"] = report(now, loader)
        write_json(directory / "state.json", state)
        return state["report"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", nargs="?", default="report",
                        choices=["report", "hook", "enable", "disable", "status"])
    action = parser.parse_args().action
    now = datetime.now(timezone.utc)
    if action in ("enable", "disable"):
        if action == "enable":
            write_json(STATE / "state.json", {"hour": int(time.time()) // 3600})
        write_json(STATE / "config.json", {"enabled": action == "enable"})
        print("사용 중 다음 정각 이후 첫 활동부터 보고합니다." if action == "enable" else "자동 보고를 껐습니다.")
    elif action == "status":
        print(json.dumps({"enabled": read_json(STATE / "config.json").get("enabled", False),
                          "last_check": read_json(STATE / "state.json")}, ensure_ascii=False))
    else:
        message = on_activity(STATE, now) if action == "hook" else report(now)
        if message:
            print(message)


if __name__ == "__main__":
    main()
