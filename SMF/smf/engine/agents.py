"""Publisher/subscriber test agents."""

from __future__ import annotations

import socket
import time
from typing import Any

from smf.config import SMFConfig
from smf.model import ExecutionPlan, ExecutionResult, Packet
from smf.mqtt.client import MQTTClient, MQTTError


class DualEndAgents:
    def __init__(self, config: SMFConfig) -> None:
        self.config = config
        self.publisher = MQTTClient(
            config.host, config.port, config.version,
            client_id=f"smf-pub-{id(self) & 0xFFFF:04x}",
            name="publisher",
        )
        self.subscriber = MQTTClient(
            config.host, config.port, config.version,
            client_id=f"smf-sub-{id(self) & 0xFFFF:04x}",
            name="subscriber",
        )
        self.last_setup_error: str | None = None

    # ------------------------------------------------------------------
    def setup(self) -> bool:
        try:
            self.subscriber.connect()
            self.publisher.connect()
            return True
        except MQTTError as exc:
            self.last_setup_error = str(exc)
            return False

    def close(self) -> None:
        try:
            self.subscriber.disconnect()
        except Exception:
            pass
        try:
            self.publisher.disconnect()
        except Exception:
            pass

    # ------------------------------------------------------------------
    def execute(self, plan: ExecutionPlan) -> ExecutionResult:
        result = ExecutionResult(plan=plan)
        started = time.time()
        self.publisher.take_responses()
        self.subscriber.take_responses()
        sent = 0
        sent_bytes = 0

        # 1) subscriber side: establish the subscription context.
        if plan.connect_subscriber:
            if not self.subscriber.ensure_connected():
                result.errors.append(f"subscriber connect failed: {self.subscriber.last_error}")
            else:
                try:
                    filters = plan.subscriber_filters or self._filters_from_packets(plan.subscriber_packets)
                    if filters and not any(p.packet_type == "SUBSCRIBE" for p in plan.subscriber_packets):
                        self.subscriber.subscribe([(f, 1) for f in filters])
                    for packet in plan.subscriber_packets:
                        sent += 1
                        sent_bytes += self.subscriber.send_packet(packet)
                        time.sleep(self.config.topic_publish_delay_ms / 2000.0)
                except (MQTTError, OSError) as exc:
                    result.errors.append(f"subscriber send: {exc}")
        else:
            raw_sent, raw_bytes, raw_errors = self._raw_send(plan.subscriber_packets, read=True)
            sent += raw_sent
            sent_bytes += raw_bytes
            result.errors.extend(raw_errors)

        # 2) let the Broker install the subscription before publishing.
        time.sleep(self.config.topic_publish_delay_ms / 1000.0)

        # 3) publisher side.
        if plan.connect_publisher:
            if not self.publisher.ensure_connected():
                result.errors.append(f"publisher connect failed: {self.publisher.last_error}")
            else:
                for packet in plan.publisher_packets:
                    try:
                        sent += 1
                        sent_bytes += self.publisher.send_packet(packet)
                        time.sleep(0.005)
                    except (MQTTError, OSError) as exc:
                        result.errors.append(f"publisher send: {exc}")
                        break
        else:
            raw_sent, raw_bytes, raw_errors = self._raw_send(plan.publisher_packets, read=True)
            sent += raw_sent
            sent_bytes += raw_bytes
            result.errors.extend(raw_errors)

        # Observation window for broker responses and message delivery.
        deadline = time.time() + self.config.wait_ms / 1000.0
        delivered = 0
        while time.time() < deadline:
            packet = self.subscriber.get_packet(timeout=0.05)
            if packet is not None:
                if packet.packet_type == "PUBLISH":
                    delivered += 1
                continue
            time.sleep(0.01)

        responses = self.publisher.take_responses() + self.subscriber.take_responses()
        result.responses = responses
        result.delivered = delivered
        result.sent_packets = sent
        result.sent_bytes = sent_bytes
        result.connection_closed = not (self.publisher.connected or not plan.connect_publisher)
        result.timed_out = delivered == 0 and not result.errors and not responses
        result.elapsed_s = time.time() - started
        return result

    def _filters_from_packets(self, packets: list[Packet]) -> list[str]:
        filters: list[str] = []
        for packet in packets:
            if packet.packet_type == "SUBSCRIBE":
                for sub in packet.fields.get("subscriptions", []):
                    if sub.get("filter"):
                        filters.append(sub["filter"])
            elif packet.packet_type == "UNSUBSCRIBE":
                filters.extend(packet.fields.get("filters", []))
        return filters

    def _raw_send(self, packets: list[Packet], read: bool = True) -> tuple[int, int, list[str]]:
        """Send packets on a fresh socket, optionally without CONNECT."""
        if not packets:
            return 0, 0, []
        errors: list[str] = []
        sent = 0
        total = 0
        try:
            sock = socket.create_connection((self.config.host, self.config.port), timeout=1.5)
            sock.settimeout(0.2)
            for packet in packets:
                data = packet.to_bytes()
                sock.sendall(data)
                sent += 1
                total += len(data)
                time.sleep(0.01)
            if read:
                try:
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        total += len(chunk)
                except (socket.timeout, OSError):
                    pass
            sock.close()
        except (OSError, ValueError) as exc:
            errors.append(f"raw send: {exc}")
        return sent, total, errors

    # ------------------------------------------------------------------
    def info(self) -> dict[str, Any]:
        return {
            "publisher_connected": self.publisher.connected,
            "subscriber_connected": self.subscriber.connected,
            "publisher_responses": len(self.publisher.responses),
            "subscriber_responses": len(self.subscriber.responses),
            "setup_error": self.last_setup_error,
        }
