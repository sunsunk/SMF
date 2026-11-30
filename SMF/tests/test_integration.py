"""End-to-end tests against the bundled demo broker."""

from __future__ import annotations

import shutil
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from smf.config import REPO_ROOT, SMFConfig
from smf.engine.agents import DualEndAgents
from smf.engine.fuzzer import FuzzEngine
from smf.knowledge.extractor import KnowledgeExtractor
from smf.knowledge.prompts import build_prompt
from smf.knowledge.templates import TemplateStore
from smf.model import ExecutionPlan, Packet, TopicEvent
from smf.report import write_report
from smf.target import MockBrokerProcess


TMP = REPO_ROOT / "runtime" / "test_tmp"


class IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        TMP.mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(TMP, ignore_errors=True)

    def test_dual_end_delivery(self) -> None:
        with MockBrokerProcess(leak_bytes=0, log_path=TMP / "broker_delivery.log") as broker:
            config = SMFConfig(host=broker.host, port=broker.port, wait_ms=250, version="v5.0")
            agents = DualEndAgents(config)
            try:
                self.assertTrue(agents.setup())
                event = TopicEvent(topic_filter="sensor/+", publish_topic="sensor/room1", session_id="test")
                packet = Packet("PUBLISH", "v5.0", {
                    "topic": "sensor/room1", "qos": 1, "packet_id": 11, "payload": b"hello",
                })
                plan = ExecutionPlan(
                    scenario="publish",
                    topic=event,
                    subscriber_filters=["sensor/+"],
                    publisher_packets=[packet],
                    expected_delivery=True,
                )
                result = agents.execute(plan)
                self.assertEqual(result.errors, [])
                self.assertGreaterEqual(result.delivered, 1)
            finally:
                agents.close()

    def test_engine_campaign_v5(self) -> None:
        with MockBrokerProcess(leak_bytes=256 * 1024, log_path=TMP / "broker_v5.log") as broker:
            config = SMFConfig(
                host=broker.host,
                port=broker.port,
                broker_pid=broker.pid,
                version="v5.0",
                iterations=6,
                wait_ms=100,
                confirm_high_priority=False,
                high_threshold=0.05,
                seeds_per_packet=2,
                runtime_dir=str(TMP),
                random_seed=42,
            )
            engine = FuzzEngine(config)
            summary = engine.run(6)
            self.assertEqual(summary["iterations"], 6)
            self.assertEqual(summary["stopped_reason"], "completed")
            self.assertGreater(len(summary["records"]), 0)
            self.assertEqual(summary["corpus"]["size"] > 20, True)
            json_path, md_path = write_report(summary, TMP, "test_report")
            self.assertTrue(json_path.exists())
            self.assertTrue(md_path.exists())

    def test_engine_campaign_v3(self) -> None:
        with MockBrokerProcess(leak_bytes=128 * 1024, log_path=TMP / "broker_v3.log") as broker:
            config = SMFConfig(
                host=broker.host,
                port=broker.port,
                broker_pid=broker.pid,
                version="v3.1.1",
                iterations=4,
                wait_ms=80,
                confirm_high_priority=False,
                seeds_per_packet=2,
                runtime_dir=str(TMP),
                random_seed=7,
            )
            engine = FuzzEngine(config)
            summary = engine.run(4)
            self.assertEqual(summary["iterations"], 4)
            self.assertNotEqual(summary["stopped_reason"], "setup_failed")

    def test_offline_extraction(self) -> None:
        extractor = KnowledgeExtractor(SMFConfig(offline=True))
        result = extractor.extract("v5.0", "CONNECT")
        self.assertEqual(result.source, "builtin")
        self.assertIn("FixedHeader", result.template)
        self.assertTrue(result.rules)
        prompt = build_prompt("structure", "v5.0", "CONNECT")
        self.assertIn("FixedHeader", prompt)

    def test_online_extraction_with_fake_endpoint(self) -> None:
        template = TemplateStore().get("v5.0", "CONNECT")

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", 0))
                self.rfile.read(length)
                body = json.dumps({
                    "choices": [{"message": {"content": json.dumps(template)}}]
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            config = SMFConfig(
                offline=False,
                llm_api_key="test",
                llm_base_url=f"http://127.0.0.1:{server.server_port}/v1",
                llm_model="fake",
                llm_rounds=2,
            )
            result = KnowledgeExtractor(config).extract("v5.0", "CONNECT")
            self.assertEqual(result.source, "llm")
            self.assertEqual(result.template["packetType"], "CONNECT")
            self.assertGreaterEqual(result.agreement, 0.99)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
