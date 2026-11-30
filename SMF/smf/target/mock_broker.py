"""A small MQTT broker used as a self-contained demo target.

It is *not* a security-hardened broker.  Its purpose is to let the complete SMF
pipeline (topic synchronization -> dual-end clients -> resource feedback) run on
a machine without Mosquitto/EMQX.  ``--leak-bytes`` injects a controlled,
clearly-labelled memory growth so that the feedback loop can be observed in a
short demo; it is disabled by default when the module is used programmatically.
"""

from __future__ import annotations

import argparse
import os
import socket
import socketserver
import sys
import threading
import time
from typing import Any

from smf.model import Packet
from smf.mqtt.codec import (
    NeedMoreData,
    ProtocolError,
    PACKET_NAMES,
    decode_packet,
    encode_packet,
)


def topic_matches(topic_filter: str, topic: str) -> bool:
    if topic.startswith("$") and (topic_filter.startswith("+") or topic_filter.startswith("#")):
        return False
    f_parts = topic_filter.split("/")
    t_parts = topic.split("/")
    i = 0
    while i < len(f_parts):
        part = f_parts[i]
        if part == "#":
            return True
        if i >= len(t_parts):
            return False
        if part != "+" and part != t_parts[i]:
            return False
        i += 1
    return i == len(t_parts)


class BrokerState:
    def __init__(self, leak_bytes: int = 0) -> None:
        self.lock = threading.RLock()
        self.clients: set["ClientHandler"] = set()
        self.started_at = time.time()
        self.packets_received = 0
        self.bytes_received = 0
        self.messages_routed = 0
        self.connections = 0
        self.protocol_errors = 0
        self.leak_bytes = leak_bytes
        # demo-only retention; grows when --leak-bytes is enabled
        self.retained_blob: list[bytes] = []
        self.retained_messages: dict[str, bytes] = {}
        self.stop_event = threading.Event()

    def register(self, client: "ClientHandler") -> None:
        with self.lock:
            self.clients.add(client)
            self.connections += 1

    def unregister(self, client: "ClientHandler") -> None:
        with self.lock:
            self.clients.discard(client)

    def leak(self, payload: bytes) -> None:
        if self.leak_bytes <= 0:
            return
        # Store a payload-sized blob plus padding.  This is intentionally a
        # memory sink, emulating a broker that keeps per-session buffers alive.
        blob = payload + b"L" * self.leak_bytes
        with self.lock:
            self.retained_blob.append(blob)
            if len(self.retained_blob) > 4096:
                del self.retained_blob[:1024]

    def route(self, topic: str, payload: bytes, qos: int, retain: bool, src: "ClientHandler") -> None:
        with self.lock:
            targets = [
                c for c in self.clients
                if c is not src and c.connected and c.matches(topic)
            ]
        for target in targets:
            target.deliver(topic, payload, qos, retain)
        if retain:
            with self.lock:
                self.retained_messages[topic] = payload

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "clients": len(self.clients),
                "packets_received": self.packets_received,
                "bytes_received": self.bytes_received,
                "messages_routed": self.messages_routed,
                "connections": self.connections,
                "protocol_errors": self.protocol_errors,
                "retained_blob": len(self.retained_blob),
                "uptime_s": round(time.time() - self.started_at, 3),
            }


class ClientHandler(socketserver.BaseRequestHandler):
    server: "ThreadingBroker"

    def setup(self) -> None:
        self.state = self.server.state
        self.sock: socket.socket = self.request
        self.sock.settimeout(1.0)
        self.subscriptions: dict[str, int] = {}
        self.connected = False
        self.version = "v5.0"
        self.client_id = ""
        self._write_lock = threading.Lock()
        self._packet_id = 0
        self._next_pid_lock = threading.Lock()
        self.state.register(self)

    def finish(self) -> None:
        self.connected = False
        self.state.unregister(self)
        try:
            self.sock.close()
        except OSError:
            pass

    def handle(self) -> None:
        buffer = b""
        while not self.state.stop_event.is_set():
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            self.state.bytes_received += len(chunk)
            buffer += chunk
            while buffer:
                try:
                    packet, consumed = decode_packet(buffer, self.version)
                except NeedMoreData:
                    break
                except ProtocolError:
                    self.state.protocol_errors += 1
                    buffer = b""
                    return
                buffer = buffer[consumed:]
                self.state.packets_received += 1
                try:
                    self.on_packet(packet)
                except (ProtocolError, OSError, ValueError):
                    self.state.protocol_errors += 1
                    return

    # ------------------------------------------------------------------
    def on_packet(self, packet: Packet) -> None:
        ptype = packet.packet_type
        if ptype == "CONNECT":
            self.handle_connect(packet)
        elif not self.connected:
            # Anything before CONNECT is a protocol violation; close.
            self.state.protocol_errors += 1
            raise ProtocolError("packet before CONNECT")
        elif ptype == "PUBLISH":
            self.handle_publish(packet)
        elif ptype == "SUBSCRIBE":
            self.handle_subscribe(packet)
        elif ptype == "UNSUBSCRIBE":
            self.handle_unsubscribe(packet)
        elif ptype == "PINGREQ":
            self.send(Packet("PINGRESP", self.version, {}))
        elif ptype == "PUBACK":
            self.state.messages_routed += 1
        elif ptype == "PUBREC":
            pid = packet.fields.get("packet_id", 1)
            self.send(Packet("PUBREL", self.version, {"packet_id": pid}))
        elif ptype == "PUBREL":
            pid = packet.fields.get("packet_id", 1)
            self.send(Packet("PUBCOMP", self.version, {"packet_id": pid}))
        elif ptype == "DISCONNECT":
            self.connected = False
            raise ProtocolError("client disconnected")
        elif ptype == "AUTH":
            # Authentication exchange is accepted but not implemented.
            pass
        else:
            # Server-to-client packets received from a client are invalid.
            self.state.protocol_errors += 1
            raise ProtocolError(f"unexpected packet {ptype}")

    def handle_connect(self, packet: Packet) -> None:
        level = packet.fields.get("protocol_level", 5)
        self.version = "v5.0" if level == 5 else "v3.1.1"
        packet.version = self.version
        self.client_id = packet.fields.get("client_id", "") or f"anon-{id(self)}"
        self.connected = True
        connack = Packet(
            "CONNACK",
            self.version,
            {"session_present": False, "reason_code": 0, "properties": {}},
        )
        self.send(connack)

    def handle_publish(self, packet: Packet) -> None:
        fields = packet.fields
        topic = fields.get("topic", "")
        qos = int(fields.get("qos", 0))
        payload = fields.get("payload", b"")
        retain = bool(fields.get("retain", False))
        if qos == 1:
            self.send(Packet("PUBACK", self.version, {"packet_id": fields.get("packet_id", 1)}))
        elif qos == 2:
            self.send(Packet("PUBREC", self.version, {"packet_id": fields.get("packet_id", 1)}))
        self.state.route(topic, payload, qos, retain, self)
        self.state.leak(payload)
        if retain:
            with self.state.lock:
                self.state.retained_messages[topic] = payload

    def handle_subscribe(self, packet: Packet) -> None:
        subs = packet.fields.get("subscriptions", [])
        codes = []
        for sub in subs:
            topic_filter = sub.get("filter", "")
            qos = int(sub.get("qos", 0))
            self.subscriptions[topic_filter] = qos
            codes.append(qos)
            # deliver retained messages on subscribe
            with self.state.lock:
                retained = list(self.state.retained_messages.items())
            for topic, payload in retained:
                if topic_matches(topic_filter, topic):
                    self.deliver(topic, payload, min(qos, 1), True)
        self.send(
            Packet(
                "SUBACK",
                self.version,
                {"packet_id": packet.fields.get("packet_id", 1), "reason_codes": codes},
            )
        )

    def handle_unsubscribe(self, packet: Packet) -> None:
        filters = packet.fields.get("filters", [])
        for topic_filter in filters:
            self.subscriptions.pop(topic_filter, None)
        self.send(
            Packet(
                "UNSUBACK",
                self.version,
                {
                    "packet_id": packet.fields.get("packet_id", 1),
                    "reason_codes": [0] * len(filters),
                },
            )
        )

    # ------------------------------------------------------------------
    def matches(self, topic: str) -> bool:
        for topic_filter in list(self.subscriptions):
            if topic_matches(topic_filter, topic):
                return True
        return False

    def deliver(self, topic: str, payload: bytes, qos: int, retain: bool = False) -> None:
        with self._next_pid_lock:
            self._packet_id = (self._packet_id % 65535) + 1
            pid = self._packet_id
        granted = 0
        for topic_filter, sub_qos in self.subscriptions.items():
            if topic_matches(topic_filter, topic):
                granted = max(granted, sub_qos)
        effective_qos = min(qos, granted)
        packet = Packet(
            "PUBLISH",
            self.version,
            {
                "topic": topic,
                "qos": effective_qos,
                "packet_id": pid if effective_qos > 0 else None,
                "payload": payload,
                "retain": retain,
            },
        )
        try:
            self.send(packet)
            self.state.messages_routed += 1
        except OSError:
            self.connected = False

    def send(self, packet: Packet) -> None:
        data = encode_packet(packet)
        with self._write_lock:
            self.sock.sendall(data)

    def _next_packet_id(self) -> int:
        with self._next_pid_lock:
            self._packet_id = (self._packet_id % 65535) + 1
            return self._packet_id


class ThreadingBroker(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], leak_bytes: int = 0) -> None:
        self.state = BrokerState(leak_bytes)
        super().__init__(addr, ClientHandler)


def free_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def run_broker(host: str, port: int, leak_bytes: int = 0) -> None:
    broker = ThreadingBroker((host, port), leak_bytes=leak_bytes)
    print(f"SMF_MOCK_BROKER_READY {host} {broker.server_address[1]} pid={os.getpid()}", flush=True)
    try:
        broker.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        broker.state.stop_event.set()
        broker.shutdown()
        broker.server_close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SMF demo MQTT broker")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18830)
    parser.add_argument("--leak-bytes", type=int, default=0,
                        help="demo-only per-message memory sink (0 disables)")
    args = parser.parse_args(argv)
    if args.port == 0:
        args.port = free_port(args.host)
    run_broker(args.host, args.port, args.leak_bytes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
