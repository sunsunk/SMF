"""Demo target helpers."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

from smf.config import REPO_ROOT
from smf.target.mock_broker import free_port


class MockBrokerProcess:
    """Start/stop the bundled demo Broker in a child process."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int | None = None,
        leak_bytes: int = 0,
        log_path: str | Path | None = None,
    ) -> None:
        self.host = host
        self.port = port or free_port(host)
        self.leak_bytes = leak_bytes
        self.log_path = Path(log_path) if log_path else REPO_ROOT / "runtime" / "mock_broker.log"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.process: subprocess.Popen | None = None
        self._log_file = None

    def start(self, timeout: float = 10.0) -> "MockBrokerProcess":
        env = os.environ.copy()
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONUTF8"] = "1"
        self._log_file = open(self.log_path, "w", encoding="utf-8")
        cmd = [
            sys.executable,
            "-m",
            "smf.target.mock_broker",
            "--host",
            self.host,
            "--port",
            str(self.port),
            "--leak-bytes",
            str(self.leak_bytes),
        ]
        self.process = subprocess.Popen(
            cmd,
            cwd=str(REPO_ROOT),
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"mock broker exited with code {self.process.returncode}; see {self.log_path}"
                )
            try:
                with socket.create_connection((self.host, self.port), timeout=0.3):
                    return self
            except OSError:
                time.sleep(0.05)
        self.stop()
        raise RuntimeError(f"mock broker did not listen on {self.host}:{self.port}")

    @property
    def pid(self) -> int | None:
        return self.process.pid if self.process else None

    @property
    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self) -> None:
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def __enter__(self) -> "MockBrokerProcess":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
