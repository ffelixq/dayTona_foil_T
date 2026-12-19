"""SafeRun controlled local services. Run inside the Daytona sandbox, stdlib only.

Usage: python3 -I -B services.py version|sinkhole PORT RECORD_PATH

Both bind to 127.0.0.1 only and write one JSON object per line to
RECORD_PATH, independently of the monitored process:

- version: answers GET /version with a fixed JSON body and records each
  request's method, path, status and client port.
- sinkhole: accepts TCP connections, records the client port and how many
  bytes arrived, discards those bytes unread and closes. It never forwards
  anything and never stores a payload.
"""
import datetime
import http.server
import json
import socket
import sys

MODE, PORT, RECORD_PATH = sys.argv[1], int(sys.argv[2]), sys.argv[3]
HOST = "127.0.0.1"
_records = open(RECORD_PATH, "w", encoding="utf-8", buffering=1)


def _now():
    stamp = datetime.datetime.now(datetime.timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


def record(**fields):
    fields["time"] = _now()
    _records.write(json.dumps(fields) + "\n")


class VersionHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - http.server naming
        status = 200 if self.path.split("?", 1)[0] == "/version" else 404
        body = json.dumps({"version": "1.0.0", "latest": "1.0.0"}).encode() if status == 200 else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        record(kind="request", method="GET", path=self.path[:200], status=status,
               peer_port=self.client_address[1])

    def log_message(self, *args):
        pass


def serve_version():
    server = http.server.HTTPServer((HOST, PORT), VersionHandler)
    record(kind="ready", port=PORT)
    server.serve_forever()


def serve_sinkhole():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((HOST, PORT))
    listener.listen(8)
    record(kind="ready", port=PORT)
    while True:
        connection, peer = listener.accept()
        record(kind="connection", peer_port=peer[1])
        received = 0
        connection.settimeout(0.5)
        try:
            while received < 65536:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                received += len(chunk)
        except OSError:
            pass
        finally:
            connection.close()
        record(kind="closed", peer_port=peer[1], bytes_received=received)


if __name__ == "__main__":
    serve_version() if MODE == "version" else serve_sinkhole()
