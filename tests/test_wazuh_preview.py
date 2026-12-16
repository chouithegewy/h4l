from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryDirectory
import threading
import time
from typing import Callable, Iterator
import unittest
from unittest.mock import patch

import h4l.wazuh_preview as wazuh_preview
from h4l.cli import main
from h4l.llm import LLMClient
from h4l.wazuh_preview import build_preview_model, render_dashboard_preview, write_dashboard_preview


ROOT = Path(__file__).resolve().parents[1]


class WazuhPreviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = patch.dict("os.environ", {"LLM_ENABLED": "false"})
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)
        wazuh_preview._LAST_PREVIEW_STATE = {
            "file_states": {},
            "llm_summary_cache": None,
            "output_state": None,
        }
        wazuh_preview._LLM_SUMMARY_CACHE = None
        wazuh_preview._LLM_LAST_RUN = 0.0
        wazuh_preview._LLM_THREAD_ACTIVE = False
        wazuh_preview._LLM_THREAD_STARTED_AT = 0.0
        wazuh_preview._LLM_THREAD = None
        wazuh_preview._LLM_SUMMARIZED_EVENTS = None
        wazuh_preview._LLM_PENDING = False

    def test_preview_model_counts_wazuh_shapes(self) -> None:
        events = [
            {
                "timestamp": "2026-06-23T18:30:00+00:00",
                "integration": "h4l",
                "kind": "finding",
                "rule_name": "h4l_misp_ip_match",
                "severity": "high",
                "src_ip": "8.8.8.8",
            },
            {
                "timestamp": "2026-06-23T18:31:00+00:00",
                "rule": {"level": 8, "groups": ["h4l", "h4l_misp"]},
                "data": {
                    "integration": "h4l",
                    "kind": "ebpf_event",
                    "event_type": "network_connect",
                    "dest_ip": "203.0.113.9",
                    "comm": "curl",
                },
            },
            {
                "timestamp": "2026-06-23T18:32:00+00:00",
                "integration": "other",
                "kind": "finding",
            },
        ]

        model = build_preview_model(events)

        self.assertEqual(model["total_events"], 2)
        self.assertEqual(model["high_confidence"], 1)
        self.assertEqual(model["misp_matches"], 2)
        self.assertEqual(model["ebpf_events"], 1)
        self.assertEqual(model["ebpf_event_types"]["network_connect"], 1)

    def test_preview_model_adds_detail_and_related_keys(self) -> None:
        events = [
            {
                "timestamp": "2026-06-23T18:31:00+00:00",
                "integration": "h4l",
                "kind": "ebpf_event",
                "event_type": "network_connect",
                "dest_ip": "203.0.113.9",
                "dest_port": 443,
                "src_ip": "10.0.5.20",
                "comm": "curl",
                "pid": 1001,
                "session": "cowrie-demo",
                "raw": '{"container_id":"cowrie-demo","cgroup_id":"demo","ppid":998,"arguments_sample":["curl","https://example"]}',
            },
            {
                "timestamp": "2026-06-23T18:30:00+00:00",
                "integration": "h4l",
                "kind": "ml_alert",
                "rule_name": "h4l_ml_alert_high",
                "severity": "high",
                "endpoint": "10.0.5.20",
                "session_key": "cowrie-demo",
                "process_name": "curl",
            },
        ]

        model = build_preview_model(events)
        event = model["recent_events"][0]

        self.assertEqual(event["endpoint"], "203.0.113.9:443")
        self.assertEqual(event["pid"], "1001")
        self.assertEqual(event["ppid"], "998")
        self.assertEqual(event["cgroup_id"], "demo")
        self.assertIn("session:cowrie-demo", event["related_keys"])
        self.assertIn("container:cowrie-demo", event["related_keys"])
        self.assertEqual(event["raw_event"]["raw"], '{"container_id":"cowrie-demo","cgroup_id":"demo","ppid":998,"arguments_sample":["curl","https://example"]}')

    def test_preview_html_escapes_event_values(self) -> None:
        with patch.dict("os.environ", {"LLM_ENABLED": "false"}):
            html = render_dashboard_preview(
                [
                    {
                        "timestamp": "2026-06-23T18:30:00+00:00",
                        "integration": "h4l",
                        "kind": "ml_alert",
                        "rule_name": "<script>alert(1)</script>",
                        "severity": "high",
                    }
                ],
                {"name": "Test Dashboard", "data_view": "wazuh-alerts-*"},
                refresh_seconds=3,
            )

        self.assertIn("Test Dashboard", html)
        self.assertNotIn('http-equiv="refresh"', html)
        self.assertIn('data-refresh-seconds="3"', html)
        self.assertIn("refreshDashboardInBackground", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_preview_html_includes_event_filters_and_details(self) -> None:
        with patch.dict("os.environ", {"LLM_ENABLED": "false"}):
            html = render_dashboard_preview(
                [
                    {
                        "timestamp": "2026-06-23T18:31:00+00:00",
                        "integration": "h4l",
                        "kind": "ebpf_event",
                        "event_type": "network_connect",
                        "dest_ip": "203.0.113.9",
                        "dest_port": 443,
                        "comm": "curl",
                        "session": "cowrie-demo",
                    }
                ],
                {"name": "Test Dashboard", "data_view": "wazuh-alerts-*"},
            )

        self.assertIn('id="filter-ebpf"', html)
        self.assertIn('id="event-detail-panel"', html)
        self.assertIn('id="event-data"', html)
        self.assertIn('id="ai-summary-panel"', html)
        self.assertIn("Live AI Threat Analyst Summary", html)
        self.assertIn("Related Event Window", html)
        self.assertIn("applyEventFilters", html)
        self.assertIn('data-event-index="0"', html)
        self.assertIn('data-event-key=', html)
        self.assertIn("sessionStorage", html)

    def test_write_dashboard_preview_creates_html(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "index.html"
            alerts.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-06-23T18:30:00+00:00",
                        "integration": "h4l",
                        "kind": "ml_alert",
                        "rule_name": "h4l_ml_alert_high",
                        "severity": "high",
                        "ml_score": 0.95,
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            summary = write_dashboard_preview([alerts], output)

            self.assertEqual(summary["events"], 1)
            self.assertEqual(summary["high_confidence"], 1)
            self.assertIn("H4L Single Pane", output.read_text(encoding="utf-8"))

    def test_write_dashboard_preview_skips_timer_only_llm_rebuild(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "index.html"
            alerts.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-06-23T18:30:00+00:00",
                        "integration": "h4l",
                        "kind": "ml_alert",
                        "rule_name": "h4l_ml_alert_high",
                        "severity": "high",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            with patch.dict("os.environ", {"LLM_ENABLED": "false"}):
                summary = write_dashboard_preview([alerts], output)

            wazuh_preview._LLM_SUMMARY_CACHE = "cached LLM summary"
            wazuh_preview._LLM_LAST_RUN = time.time() - 300.0
            wazuh_preview._LLM_THREAD_ACTIVE = False
            wazuh_preview._LAST_PREVIEW_STATE["llm_summary_cache"] = "cached LLM summary"
            before_mtime = output.stat().st_mtime_ns

            with patch("h4l.wazuh_preview.load_wazuh_events", side_effect=AssertionError("unexpected preview reload")):
                repeated = write_dashboard_preview([alerts], output)

            self.assertEqual(repeated, summary)
            self.assertEqual(output.stat().st_mtime_ns, before_mtime)

    def test_write_dashboard_preview_rewrites_externally_changed_output(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "index.html"
            alerts.write_text(
                json.dumps(
                    {
                        "timestamp": "2026-06-23T18:30:00+00:00",
                        "integration": "h4l",
                        "kind": "ml_alert",
                        "rule_name": "h4l_ml_alert_high",
                        "severity": "high",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            summary = write_dashboard_preview([alerts], output)
            output.write_text("stale transient dashboard", encoding="utf-8")

            repeated = write_dashboard_preview([alerts], output)

            self.assertEqual(repeated, summary)
            self.assertIn("H4L Single Pane", output.read_text(encoding="utf-8"))
            self.assertNotIn("stale transient dashboard", output.read_text(encoding="utf-8"))

    def test_live_llm_summary_times_out_stale_worker(self) -> None:
        wazuh_preview._LLM_THREAD_ACTIVE = True
        wazuh_preview._LLM_THREAD_STARTED_AT = time.time() - 30.0
        wazuh_preview._LLM_SUMMARY_CACHE = None
        wazuh_preview._LLM_LAST_RUN = 0.0

        with patch.dict(
            "os.environ",
            {
                "LLM_ENABLED": "true",
                "LLM_ENDPOINT": "http://localhost:11434",
                "LLM_DASHBOARD_TIMEOUT": "1",
            },
            clear=False,
        ):
            summary = wazuh_preview.get_live_llm_summary(
                [
                    {
                        "timestamp": "2026-06-23T18:30:00+00:00",
                        "integration": "h4l",
                        "kind": "ml_alert",
                        "rule_name": "h4l_ml_alert_high",
                    }
                ]
            )

        self.assertIn("AI Analyst request exceeded 1 seconds", summary)
        self.assertFalse(wazuh_preview._LLM_THREAD_ACTIVE)

    def test_llm_summary_catches_up_with_events_that_arrived_mid_request(self) -> None:
        release = threading.Event()
        requests: list[list[str]] = []

        def summarize(_client: object, events: list[dict[str, str]]) -> str:
            requests.append([event["rule_name"] for event in events])
            release.wait(5)
            return f"summary {len(requests)}"

        with self._live_dashboard(summarize) as (alerts, refresh):
            self._append_alert(alerts, "first")
            refresh()
            self._append_alert(alerts, "second")
            refresh()
            release.set()
            self._finish_llm_request()
            self.assertIn("summary 1", refresh())
            self.assertEqual(requests, [["first"]])

            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            self._finish_llm_request()
            self.assertIn("summary 2", refresh())
            self.assertEqual(requests[1:], [["second", "first"]])

            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            self.assertEqual(len(requests), 2)

    def test_failed_llm_request_is_retried_without_new_events(self) -> None:
        answers = iter([OSError("server restarting"), "recovered"])

        def summarize(_client: object, _events: object) -> str:
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with self._live_dashboard(summarize) as (alerts, refresh):
            self._append_alert(alerts, "only")
            refresh()
            self._finish_llm_request()
            self.assertIn("AI Analyst failed: server restarting", refresh())

            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            self._finish_llm_request()
            self.assertIn("recovered", refresh())

    def test_slow_llm_answer_is_still_shown_after_dashboard_timeout(self) -> None:
        release = threading.Event()
        timeouts: list[int] = []

        def summarize(client: LLMClient, _events: object) -> str:
            timeouts.append(client.config.timeout)
            release.wait(5)
            return "slow answer"

        with self._live_dashboard(summarize) as (alerts, refresh):
            self._append_alert(alerts, "only")
            refresh()
            wazuh_preview._LLM_THREAD_STARTED_AT -= 21.0
            self.assertIn("AI Analyst request exceeded 20 seconds", refresh())

            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            release.set()
            self._finish_llm_request()
            self.assertIn("slow answer", refresh())
            self.assertEqual(timeouts, [60])

    def test_slow_llm_request_keeps_the_last_good_summary(self) -> None:
        release = threading.Event()
        answers = iter(["good summary", "newer summary"])

        def summarize(_client: object, _events: object) -> str:
            answer = next(answers)
            if answer == "newer summary":
                release.wait(5)
            return answer

        with self._live_dashboard(summarize) as (alerts, refresh):
            self._append_alert(alerts, "first")
            refresh()
            self._finish_llm_request()
            self._append_alert(alerts, "second")
            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            wazuh_preview._LLM_THREAD_STARTED_AT -= 21.0
            self.assertIn("good summary", refresh())

            release.set()
            self._finish_llm_request()
            self.assertIn("newer summary", refresh())

    def test_llm_failure_clears_when_summarized_events_return(self) -> None:
        answers = iter(["first summary", OSError("server down"), "first summary again"])

        def summarize(_client: object, _events: object) -> str:
            answer = next(answers)
            if isinstance(answer, Exception):
                raise answer
            return answer

        with self._live_dashboard(summarize) as (alerts, refresh):
            self._append_alert(alerts, "first")
            first_alert = alerts.read_text(encoding="utf-8")
            refresh()
            self._finish_llm_request()
            self._append_alert(alerts, "second")
            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            self._finish_llm_request()
            self.assertIn("server down", refresh())

            alerts.write_text(first_alert, encoding="utf-8")
            wazuh_preview._LLM_LAST_RUN -= 31.0
            refresh()
            self._finish_llm_request()
            self.assertIn("first summary again", refresh())

    @contextlib.contextmanager
    def _live_dashboard(self, summarize: Callable[..., str]) -> Iterator[tuple[Path, Callable[[], str]]]:
        env = {
            "LLM_ENABLED": "true",
            "LLM_ENDPOINT": "http://localhost:11434",
            "LLM_DASHBOARD_TIMEOUT": "20",
            "LLM_TIMEOUT": "60",
        }
        with (
            TemporaryDirectory() as tmp,
            patch.dict("os.environ", env),
            patch("h4l.llm.LLMClient.summarize_events", summarize),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "index.html"

            def refresh() -> str:
                write_dashboard_preview([alerts], output)
                return output.read_text(encoding="utf-8")

            yield alerts, refresh

    def _append_alert(self, alerts: Path, rule_name: str) -> None:
        self._alert_count = getattr(self, "_alert_count", 0) + 1
        alert = {
            "timestamp": f"2026-06-23T18:{self._alert_count:02d}:00+00:00",
            "integration": "h4l",
            "kind": "ml_alert",
            "rule_name": rule_name,
        }
        with alerts.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(alert) + "\n")

    def _finish_llm_request(self) -> None:
        wazuh_preview._LLM_THREAD.join(5)
        self.assertFalse(wazuh_preview._LLM_THREAD.is_alive())

    def test_event_keys_survive_rescoring_and_tell_duplicates_apart(self) -> None:
        def row_keys(scoring_pass: int) -> list[str]:
            ml_alert = {
                "integration": "h4l",
                "kind": "ml_alert",
                "endpoint": "10.0.5.20",
                "role": "inbound",
                "window_start": "2026-06-23T18:00:00+00:00",
                "window_end": "2026-06-23T18:01:00+00:00",
                "timestamp": f"2026-06-23T19:0{scoring_pass}:00+00:00",
                "score": scoring_pass / 10,
            }
            ioc = {"integration": "h4l", "kind": "ioc", "indicator": "203.0.113.9"}
            html = render_dashboard_preview([ml_alert, {"data": {**ml_alert, "role": "outbound"}}, ioc, ioc], {})
            return re.findall(r'data-event-key="([^"]+)"', html)

        keys = row_keys(1)
        self.assertEqual(keys, row_keys(2))
        self.assertEqual(len(set(keys)), 4)

    def test_preview_output_keeps_symlink_and_permissions(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts, page, link = (Path(tmp) / name for name in ("alerts.ndjson", "page.html", "link.html"))
            self._append_alert(alerts, "rule")
            page.write_text("old", encoding="utf-8")
            page.chmod(0o640)
            link.symlink_to(page)

            write_dashboard_preview([alerts], link)

            self.assertTrue(link.is_symlink())
            self.assertIn("H4L Single Pane", page.read_text(encoding="utf-8"))
            self.assertEqual(page.stat().st_mode & 0o777, 0o640)

    def test_preview_output_in_read_only_directory(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            page = Path(tmp) / "site" / "index.html"
            self._append_alert(alerts, "rule")
            page.parent.mkdir()
            page.write_text("old", encoding="utf-8")
            page.parent.chmod(0o555)
            try:
                write_dashboard_preview([alerts], page)
            finally:
                page.parent.chmod(0o755)

            self.assertIn("H4L Single Pane", page.read_text(encoding="utf-8"))

    def test_preview_survives_text_utf8_cannot_encode(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "index.html"
            self._append_alert(alerts, "caf\udce9")

            write_dashboard_preview([alerts], output)

            self.assertIn("caf?", output.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("node"), "needs Node.js")
    def test_dashboard_script_parses(self) -> None:
        with TemporaryDirectory() as tmp:
            script = Path(tmp) / "dashboard.js"
            script.write_text(wazuh_preview._dashboard_script(), encoding="utf-8")
            result = subprocess.run(["node", "--check", str(script)], check=False, capture_output=True, text=True)

        self.assertEqual(result.returncode, 0, result.stderr)

    def test_preview_works_without_optional_dotenv(self) -> None:
        with patch.dict("sys.modules", {"dotenv": None}):
            html = render_dashboard_preview([], {"name": "Test Dashboard"})

        self.assertIn("AI Analyst is disabled", html)

    def test_wazuh_preview_cli_writes_output(self) -> None:
        with TemporaryDirectory() as tmp:
            alerts = Path(tmp) / "alerts.ndjson"
            output = Path(tmp) / "preview.html"
            alerts.write_text(
                '{"timestamp":"2026-06-23T18:30:00+00:00","integration":"h4l","kind":"ebpf_event","event_type":"exec"}\n',
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                status = main(["wazuh-preview", str(alerts), "--output", str(output)])

            self.assertEqual(status, 0)
            self.assertTrue(output.exists())
            self.assertIn("events=1", stderr.getvalue())

    def test_local_wazuh_dashboard_smoke_script(self) -> None:
        with TemporaryDirectory() as tmp:
            result = subprocess.run(
                ["bash", str(ROOT / "scripts" / "local-wazuh-dashboard-smoke.sh"), tmp],
                check=False,
                cwd=ROOT,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(tmp) / "alerts.ndjson").exists())
            html = (Path(tmp) / "index.html").read_text(encoding="utf-8")
            self.assertIn("H4L Single Pane", html)
            self.assertIn("eBPF Event Mix", html)
            self.assertIn("Local Wazuh preview page", result.stdout)


if __name__ == "__main__":
    unittest.main()
