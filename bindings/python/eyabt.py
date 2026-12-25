# SPDX-License-Identifier: LicenseRef-EYabT-1.0
"""EYabT from Python. Starts `eyabt-cli api` and talks to it over its pipes.

    from eyabt import Eyabt
    with Eyabt("me.key", "127.0.0.1:7001") as net:
        net.call("send", to=friend_id, text="hi")
        for event in net.events(timeout=10):
            print(event)
"""
import json
import queue
import subprocess
import threading
import time


class EyabtError(Exception):
    pass


class Eyabt:
    def __init__(self, identity_file, connect, bridge=None, binary="eyabt-cli"):
        args = [binary, "api", "--identity-file", identity_file, "--connect", connect]
        if bridge:
            args += ["--bridge", bridge]
        self._process = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
        )
        self._events = queue.Queue()
        self._replies = queue.Queue()
        self._ref = 0
        threading.Thread(target=self._read, daemon=True).start()
        ready = self.wait("ready", timeout=15)
        self.node_id = ready["node"]

    def _read(self):
        for line in self._process.stdout:
            message = json.loads(line)
            (self._events if "event" in message else self._replies).put(message)
        self._events.put(None)
        self._replies.put(None)

    def call(self, cmd, **fields):
        """Run one command and return its reply; raises EyabtError if refused."""
        self._ref += 1
        fields.update(cmd=cmd, ref=self._ref)
        self._process.stdin.write(json.dumps(fields) + "\n")
        self._process.stdin.flush()
        reply = self._replies.get(timeout=15)
        if reply is None:
            raise EyabtError("eyabt-cli stopped")
        if not reply["ok"]:
            raise EyabtError(reply["error"])
        return reply

    def events(self, timeout):
        """Yield events until `timeout` seconds pass."""
        end = time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            try:
                event = self._events.get(timeout=left)
            except queue.Empty:
                return
            if event is None:
                raise EyabtError("eyabt-cli stopped")
            yield event

    def wait(self, kind, timeout=30):
        """Return the next event of this kind (others are dropped)."""
        for event in self.events(timeout):
            if event["event"] == kind:
                return event
        raise EyabtError(f"no '{kind}' event in {timeout}s")

    def close(self):
        self._process.stdin.close()
        try:
            self._process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._process.kill()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
