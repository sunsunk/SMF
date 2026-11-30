"""A minimal, fuzzing-friendly MQTT client.

Compared with a production client this class deliberately exposes
``send_bytes`` so the engine can inject malformed control packets.  It still
implements enough of the protocol (CONNACK/SUBACK waits, QoS 1/2 inbound
acknowledgements, keep-alive) to drive a real Broker during a campaign.
"""

from __future__ import annotations

import queue
import socket
import threading
import time
import uuid
from typing import Any

from smf.model import Packet
from smf.mqtt.codec import (
    NeedMoreData,
    ProtocolError,
    decode_packet,
    encode_packet,
)


class MQTTError(RuntimeError):
    pass


class ConnectionRefused(MQTTError):
    pass


class MQTTClient:
    def __init__(
        self,
        host: str,
        port: int,
        version: str = "v5.0",
        client_id: str | None = None,
        keep_alive: int = 60,
        clean_start: bool = True,
        username: str | None = None,
        password: str | bytes | None = None,
        connect_timeout: float = 3.0,
        socket_timeout: float = 2.0,
        name: str = "client",
    ) -> None:
        self.host = host
        self.port = port
        self.version = version
        self.client_id = client_id or f"smf-{name}-{uuid.uuid4().hex[:8]}"
        self.keep_alive = keep_alive
        self.clean_start = clean_start
        self.username = username
        self.password = password
        self.connect_timeout = connect_timeout
        self.socket_timeout = socket_timeout
        self.name = name

        self._sock: socket.socket | None = None
        self._recv_thread: threading.Thread | None = None
        self._send_lock = threading.Lock()
        self._stop = threading.Event()
        self._connected = threading.Event()
        self.inbox: "queue.Queue[Packet]" = queue.Queue(maxsize=4096)
        self.responses: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.bytes_sent = 0
        self.bytes_received = 0
        self.last_error: str | None = None
        self._pending_pubrel: set[int] = set()
        self._connack: Packet | None = None
        self._suback_waiters: dict[int, threading.Event] = {}
        self._puback_waiters: dict[int, threading.Event] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    @property
    def connected(self) -> bool:
        return self._connected.is_set() and self._sock is not None

    def connect(self) -> Packet:
        self.close()
        self._stop.clear()
        self._connected.clear()
        self.errors.clear()
        self.responses.clear()
        self.bytes_sent = 0
        self.bytes_received = 0
        self.last_error = None
        self._connack = None
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
            sock.settimeout(self.socket_timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError as exc:
            raise ConnectionRefused(f"cannot connect to {self.host}:{self.port}: {exc}") from exc
        self._sock = sock
        fields: dict[str, Any] = {
            "client_id": self.client_id,
            "clean_start": self.clean_start,
            "keep_alive": self.keep_alive,
            "protocol_level": 5 if self.version == "v5.0" else 4,
        }
        if self.version == "v5.0":
            fields["properties"] = {"SessionExpiryInterval": 0}
        if self.username is not None:
            fields["username"] = self.username
            fields["username_flag"] = True
        if self.password is not None:
            fields["password"] = self.password
            fields["password_flag"] = True
        packet = Packet("CONNECT", self.version, fields)
        self._send(packet.to_bytes())
        # CONNACK must be read before the receiver thread takes over.
        connack = self._read_one(timeout=self.connect_timeout)
        while connack is not None and connack.packet_type != "CONNACK":
            connack = self._read_one(timeout=self.connect_timeout)
        if connack is None:
            self.close()
            raise ConnectionRefused("no CONNACK received")
        self._connack = connack
        reason = int(connack.fields.get("reason_code", 0))
        if reason != 0:
            self.close()
            raise ConnectionRefused(f"broker refused connection, reason code {reason}")
        self._connected.set()
        self._recv_thread = threading.Thread(
            target=self._recv_loop, name=f"smf-{self.name}-rx", daemon=True
        )
        self._recv_thread.start()
        return connack

    def close(self) -> None:
        self._stop.set()
        self._connected.clear()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        thread = self._recv_thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        self._recv_thread = None

    def disconnect(self, reason_code: int = 0) -> None:
        if self.connected:
            try:
                self._send(
                    Packet("DISCONNECT", self.version, {"reason_code": reason_code}).to_bytes()
                )
            except OSError:
                pass
            time.sleep(0.02)
        self.close()

    def ensure_connected(self) -> bool:
        if self.connected:
            return True
        try:
            self.connect()
            return True
        except (ConnectionRefused, OSError) as exc:
            self.last_error = str(exc)
            return False

    # ------------------------------------------------------------------
    # sending
    # ------------------------------------------------------------------
    def _send(self, data: bytes) -> int:
        sock = self._sock
        if sock is None:
            raise MQTTError("socket is closed")
        with self._send_lock:
            sock.sendall(data)
            self.bytes_sent += len(data)
        return len(data)

    def send_packet(self, packet: Packet) -> int:
        return self._send(packet.to_bytes())

    def send_bytes(self, data: bytes) -> int:
        return self._send(data)

    def subscribe(self, filters: list[tuple[str, int]] | list[str], timeout: float = 2.0) -> Packet | None:
        packet_id = self._next_packet_id()
        subs = []
        for item in filters:
            if isinstance(item, tuple):
                subs.append({"filter": item[0], "qos": item[1]})
            else:
                subs.append({"filter": item, "qos": 0})
        packet = Packet(
            "SUBSCRIBE",
            self.version,
            {"packet_id": packet_id, "subscriptions": subs},
        )
        waiter = threading.Event()
        self._suback_waiters[packet_id] = waiter
        self._send(packet.to_bytes())
        waiter.wait(timeout)
        self._suback_waiters.pop(packet_id, None)
        return self._last_suback

    _last_suback: Packet | None = None

    def unsubscribe(self, filters: list[str], timeout: float = 2.0) -> Packet | None:
        packet_id = self._next_packet_id()
        packet = Packet("UNSUBSCRIBE", self.version, {"packet_id": packet_id, "filters": filters})
        self._send(packet.to_bytes())
        deadline = time.time() + timeout
        while time.time() < deadline:
            pkt = self.get_packet(timeout=0.1)
            if pkt is not None and pkt.packet_type == "UNSUBACK":
                return pkt
        return None

    def publish(
        self,
        topic: str,
        payload: bytes | str,
        qos: int = 0,
        retain: bool = False,
        packet_id: int | None = None,
        properties: dict[str, Any] | None = None,
    ) -> Packet:
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        fields: dict[str, Any] = {
            "topic": topic,
            "qos": qos,
            "retain": retain,
            "payload": payload,
        }
        if qos > 0:
            fields["packet_id"] = packet_id if packet_id is not None else self._next_packet_id()
        if properties:
            fields["properties"] = properties
        packet = Packet("PUBLISH", self.version, fields)
        self.send_packet(packet)
        return packet

    def ping(self) -> None:
        self.send_packet(Packet("PINGREQ", self.version, {}))

    # ------------------------------------------------------------------
    # receiving
    # ------------------------------------------------------------------
    def _read_one(self, timeout: float) -> Packet | None:
        sock = self._sock
        if sock is None:
            return None
        sock.settimeout(timeout)
        buffer = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                chunk = sock.recv(65536)
            except socket.timeout:
                return None
            except OSError as exc:
                self.last_error = str(exc)
                return None
            if not chunk:
                return None
            self.bytes_received += len(chunk)
            buffer += chunk
            try:
                packet, consumed = decode_packet(buffer, self.version)
            except NeedMoreData:
                continue
            except ProtocolError as exc:
                self.last_error = f"protocol error: {exc}"
                return None
            if consumed < len(buffer):
                # Extremely rare before the receiver thread starts; keep the
                # extra bytes for the next read.
                self._prebuffer = buffer[consumed:]
            return packet
        return None

    _prebuffer: bytes = b""

    def _recv_loop(self) -> None:
        buffer = self._prebuffer
        self._prebuffer = b""
        sock = self._sock
        while not self._stop.is_set() and sock is not None:
            try:
                sock.settimeout(0.5)
                chunk = sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as exc:
                if not self._stop.is_set():
                    self.last_error = str(exc)
                break
            if not chunk:
                break
            self.bytes_received += len(chunk)
            buffer += chunk
            while buffer:
                try:
                    packet, consumed = decode_packet(buffer, self.version)
                except NeedMoreData:
                    break
                except ProtocolError as exc:
                    self.last_error = f"protocol error: {exc}"
                    self.errors.append(self.last_error)
                    buffer = b""
                    break
                buffer = buffer[consumed:]
                self._handle_inbound(packet)
        if not self._stop.is_set():
            self.last_error = self.last_error or "connection closed by broker"
            self.errors.append(self.last_error)
        self._connected.clear()

    def _handle_inbound(self, packet: Packet) -> None:
        ptype = packet.packet_type
        if ptype == "PUBLISH":
            qos = int(packet.fields.get("qos", 0))
            if qos == 1:
                self._send(
                    Packet(
                        "PUBACK",
                        self.version,
                        {"packet_id": packet.fields.get("packet_id", 1)},
                    ).to_bytes()
                )
            elif qos == 2:
                self._pending_pubrel.add(int(packet.fields.get("packet_id", 1)))
                self._send(
                    Packet(
                        "PUBREC",
                        self.version,
                        {"packet_id": packet.fields.get("packet_id", 1)},
                    ).to_bytes()
                )
            try:
                self.inbox.put_nowait(packet)
            except queue.Full:
                try:
                    self.inbox.get_nowait()
                except queue.Empty:
                    pass
                self.inbox.put_nowait(packet)
        elif ptype == "PUBREL":
            pid = int(packet.fields.get("packet_id", 1))
            self._pending_pubrel.discard(pid)
            self._send(Packet("PUBCOMP", self.version, {"packet_id": pid}).to_bytes())
            self.responses.append({"packet_type": ptype, "packet_id": pid, "reason_code": 0})
        elif ptype == "PUBREC":
            pid = int(packet.fields.get("packet_id", 1))
            self._send(Packet("PUBREL", self.version, {"packet_id": pid}).to_bytes())
            self.responses.append({"packet_type": ptype, "packet_id": pid, "reason_code": int(packet.fields.get("reason_code", 0))})
        elif ptype == "SUBACK":
            self._last_suback = packet
            pid = int(packet.fields.get("packet_id", 1))
            waiter = self._suback_waiters.get(pid)
            if waiter:
                waiter.set()
            self.responses.append({
                "packet_type": ptype,
                "packet_id": pid,
                "reason_codes": packet.fields.get("reason_codes", []),
            })
        elif ptype in ("PUBACK", "PUBCOMP", "UNSUBACK", "CONNACK", "PINGRESP", "DISCONNECT", "AUTH"):
            self.responses.append({
                "packet_type": ptype,
                "packet_id": packet.fields.get("packet_id"),
                "reason_code": packet.fields.get("reason_code", 0),
            })
            if ptype == "DISCONNECT":
                self._connected.clear()
        else:
            self.responses.append({"packet_type": ptype})

    def get_packet(self, timeout: float = 0.0) -> Packet | None:
        try:
            return self.inbox.get(timeout=timeout) if timeout > 0 else self.inbox.get_nowait()
        except queue.Empty:
            return None

    def drain(self) -> list[Packet]:
        packets = []
        while True:
            try:
                packets.append(self.inbox.get_nowait())
            except queue.Empty:
                break
        return packets

    def take_responses(self) -> list[dict[str, Any]]:
        with self._lock:
            data = list(self.responses)
            self.responses.clear()
        return data

    # ------------------------------------------------------------------
    # utilities
    # ------------------------------------------------------------------
    _packet_id = 0

    def _next_packet_id(self) -> int:
        with self._lock:
            self._packet_id = (self._packet_id % 65535) + 1
            return self._packet_id

    @property
    def connack(self) -> Packet | None:
        return self._connack
