"""Fresh direct checks for the user's active-use/hourly reporting contract."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest

SPEC = importlib.util.spec_from_file_location("reset_report", Path(__file__).with_name("report.py"))
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)
NOW = datetime(2026, 10, 25, 5, 30, tzinfo=timezone.utc)


def observation():
    return {"data": {"scheduled_reset": None, "active_watch": None,
                     "stats": {"last_reset_at": "2026-10-24T00:00:00Z", "avg_interval_days": 2}},
            "meta": {"generated_at": NOW.isoformat()}}


class ReportTests(unittest.TestCase):
    def test_announced_deadline_is_korean_time_and_never_completion(self):
        payload = observation()
        payload["data"]["scheduled_reset"] = {"reset_type": "regular", "scheduled_for": "2026-10-25T07:00:00Z"}
        self.assertIn("10/25 16:00 KST", tool.summarize(payload, NOW))
        self.assertIn("완료 미확인", tool.summarize(payload, NOW + timedelta(hours=2)))
        payload["data"]["scheduled_reset"] = {"reset_type": "banked", "scheduled_for": None}
        self.assertIn("적립형 리셋 예고 있음 · 시각 미정", tool.summarize(payload, NOW))

    def test_watch_expires_and_zero_probability_is_preserved(self):
        payload = observation()
        payload["data"]["active_watch"] = {"forecast_window": "next 24 hours", "reset_chance_percent": 0,
                                           "expires_at": "2026-10-25T06:00:00Z"}
        self.assertIn("사이트 전망: next 24 hours · 0%", tool.summarize(payload, NOW))
        self.assertIn("단순 평균 추정", tool.summarize(payload, NOW + timedelta(hours=1)))

    def test_average_is_only_a_rough_future_estimate(self):
        payload = observation()
        self.assertIn("10/26 09:00 KST 전후(낮은 신뢰)", tool.summarize(payload, NOW))
        self.assertIn("추정 어려움", tool.summarize(payload, NOW + timedelta(days=3)))
        payload["data"]["stats"]["avg_interval_days"] = None
        self.assertIn("근거 부족", tool.summarize(payload, NOW))

    def test_stale_metadata_and_bad_payload_do_not_create_fresh_facts(self):
        payload = observation()
        payload["meta"]["generated_at"] = (NOW - timedelta(hours=3)).isoformat()
        self.assertIn("자료 시각", tool.summarize(payload, NOW))
        for invalid in [{}, {"data": []}, {"data": {"scheduled_reset": {"scheduled_for": 123}}}]:
            self.assertIn("조회 실패", tool.report(NOW, lambda: invalid))

    def test_disabled_and_same_hour_do_not_request(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            calls = []
            def loader():
                calls.append(1)
                return observation()
            self.assertIsNone(tool.on_activity(directory, NOW, loader))
            self.assertEqual(list(directory.iterdir()), [])
            tool.write_json(directory / "config.json", {"enabled": True})
            tool.write_json(directory / "state.json", {"hour": int(NOW.timestamp()) // 3600})
            self.assertIsNone(tool.on_activity(directory, NOW + timedelta(minutes=29), loader))
            self.assertIsNotNone(tool.on_activity(directory, NOW + timedelta(minutes=30), loader))
            self.assertIsNone(tool.on_activity(directory, NOW + timedelta(minutes=59), loader))
            self.assertEqual(len(calls), 1)
            # No activity calls are made during absence; returning much later gives one report.
            self.assertIsNotNone(tool.on_activity(directory, NOW + timedelta(days=2), loader))
            self.assertEqual(len(calls), 2)

    def test_simultaneous_activity_claims_only_one_request(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            tool.write_json(directory / "config.json", {"enabled": True})
            barrier, calls = threading.Barrier(6), []
            def check(_):
                barrier.wait(timeout=5)
                def loader():
                    calls.append(1)
                    return observation()
                return tool.on_activity(directory, NOW, loader)
            with ThreadPoolExecutor(max_workers=6) as pool:
                results = list(pool.map(check, range(6)))
            self.assertEqual(sum(item is not None for item in results), 1)
            self.assertEqual(len(calls), 1)
            self.assertEqual(tool.read_json(directory / "state.json")["report"], next(x for x in results if x))

    def test_failed_request_is_reported_once_without_old_forecast(self):
        with tempfile.TemporaryDirectory() as temp:
            directory, calls = Path(temp), []
            tool.write_json(directory / "config.json", {"enabled": True})
            def unavailable():
                calls.append(1)
                raise OSError("network unavailable")
            self.assertIn("이번 시각의 예측 없음", tool.on_activity(directory, NOW, unavailable))
            self.assertIsNone(tool.on_activity(directory, NOW, unavailable))
            self.assertEqual(len(calls), 1)
            tool.write_json(directory / "config.json", {"enabled": False})
            self.assertIsNone(tool.on_activity(directory, NOW + timedelta(hours=2), unavailable))
            self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
