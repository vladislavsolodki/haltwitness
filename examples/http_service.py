import argparse
import hashlib
import json
import socket
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen


def attribute(key, value):
    """Encode a string attribute in OTLP JSON format."""
    return {"key": key, "value": {"stringValue": value}}


def publish(collector, attempt, names, prefix="haltwitness."):
    """Send one timestamped stage linked to its attempt and service."""
    stamp = str(time.time_ns())
    digest = hashlib.sha256((attempt + stamp + ",".join(names)).encode()).hexdigest()
    span = {
        "traceId": digest[:32],
        "spanId": digest[32:48],
        "startTimeUnixNano": stamp,
        "endTimeUnixNano": stamp,
        "attributes": [
            attribute("haltwitness.attempt.id", attempt),
            attribute("haltwitness.operation.id", "example-worker"),
            attribute("haltwitness.scope", "required"),
            attribute("haltwitness.clock", "unix"),
        ],
        "events": [{"name": prefix + name, "timeUnixNano": stamp} for name in names],
    }
    resource = {"attributes": [attribute("service.name", "reference-http")]}
    export = {"resourceSpans": [{"resource": resource, "scopeSpans": [{"spans": [span]}]}]}
    data = json.dumps(export).encode()
    request = Request(collector, data=data, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=1) as response:
        response.read()


class Worker(BaseHTTPRequestHandler):
    """Emit only the lifecycle events observed by the loopback test service."""
    def do_GET(self):
        """Wait for client disconnect and emit either a prompt stop or continued activity."""
        attempt = self.headers.get("X-HaltWitness-Attempt")
        if self.path not in ("/work", "/availability") or not attempt:
            self.send_error(404)
            return
        self.emit(attempt, "started")
        self.connection.settimeout(3)
        try:
            if self.connection.recv(1, socket.MSG_PEEK) != b"":
                return
        except ConnectionResetError:
            pass
        self.emit(attempt, "cancel_received")
        if self.server.variant == "continue":
            until = time.monotonic() + 0.3
            while time.monotonic() < until:
                time.sleep(0.03)
                self.emit(attempt, "active")
        self.emit(attempt, "stopped")


    def emit(self, attempt, event):
        """Publish an observation to the collector configured for this fixture."""
        publish(self.server.collector, attempt, [event], self.server.event_prefix)


def main():
    """Start the loopback example with the requested cancellation behavior and event names."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--collector", default="http://127.0.0.1:14318/v1/traces")
    parser.add_argument("--variant", choices=("correct", "continue"), default="correct")
    parser.add_argument("--native-events", action="store_true")
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), Worker) as server:
        server.collector, server.variant = args.collector, args.variant
        server.event_prefix = "worker." if args.native_events else "haltwitness."
        server.serve_forever()


if __name__ == "__main__":
    main()
