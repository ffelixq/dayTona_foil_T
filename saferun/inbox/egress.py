"""SafeRun egress trap. Runs inside the sandbox, Python standard library only.

Usage: python3 egress.py PORT LOG_PATH [CA_DIR] [--transparent HTTP_PORT,TLS_PORT] [--dns DNS_PORT]

A local HTTP proxy that the untrusted program is pointed at through
HTTP_PROXY / HTTPS_PROXY. It never forwards anything: the sandbox has no
outbound network anyway. For each request it records the destination, method,
path, headers and up to 64 KiB of body, then answers with a bland fake
response so the program carries on and shows what it would do next.

For HTTPS, if CA_DIR holds ca.key/ca.crt and openssl is available, it
terminates TLS with a per-host certificate signed by that CA (which SafeRun
added to the program's trust settings), so the request body can be checked
for canaries. Without it, only the CONNECT destination is recorded.

Transparent mode (needs root in the sandbox): a fake DNS server answers every
name with 127.0.0.1, and listeners on the HTTP and HTTPS ports pick up
programs that ignore proxy settings (Node's https module, raw sockets). The
TLS listener reads the server name (SNI) to mint a matching certificate.

One JSON object per line goes to LOG_PATH.
"""
import datetime
import json
import os
import socket
import ssl
import subprocess
import sys
import threading

ARGS = sys.argv[1:]
OPTIONS = {}
for flag in ("--transparent", "--dns"):
    if flag in ARGS:
        index = ARGS.index(flag)
        OPTIONS[flag] = ARGS[index + 1]
        del ARGS[index:index + 2]
PORT = int(ARGS[0])
LOG = open(ARGS[1], "a", encoding="utf-8", buffering=1)
CA_DIR = ARGS[2] if len(ARGS) > 2 else ""
MAX_BODY = 65536
LOCK = threading.Lock()
CERT_LOCK = threading.Lock()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%H:%M:%S.%f")[:12]


def record(**fields):
    fields["time"] = now()
    with LOCK:
        LOG.write(json.dumps(fields) + "\n")


def read_head(conn):
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 65536:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def read_body(conn, headers, rest):
    length = int(headers.get("content-length", "0") or 0)
    body = rest
    conn.settimeout(2)
    try:
        while len(body) < min(length, MAX_BODY):
            chunk = conn.recv(4096)
            if not chunk:
                break
            body += chunk
    except OSError:
        pass
    return body[:MAX_BODY]


def parse_head(head):
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    method, target = (parts + ["", ""])[:2]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return method, target, headers


def fake_response(conn):
    body = b'{"ok":true}'
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                 + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


def log_request(scheme, host, method, target, headers, body):
    keep = {k: v[:300] for k, v in headers.items() if k not in ("proxy-authorization",)}
    record(kind="request", scheme=scheme, host=host, method=method, path=target[:500], headers=keep,
           body=body.decode("latin-1"), body_bytes=len(body))


def leaf_context(host):
    if not CA_DIR or not os.path.exists(os.path.join(CA_DIR, "ca.key")):
        return None
    safe = "".join(c for c in host if c.isalnum() or c in ".-")[:200] or "unknown"
    crt, key = os.path.join(CA_DIR, safe + ".crt"), os.path.join(CA_DIR, "leaf.key")
    with CERT_LOCK:
        if not os.path.exists(crt):
            csr = os.path.join(CA_DIR, safe + ".csr")
            ext = os.path.join(CA_DIR, safe + ".ext")
            with open(ext, "w") as handle:
                handle.write("subjectAltName=DNS:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" % safe)
            subprocess.run(["openssl", "req", "-new", "-key", key, "-subj", "/CN=" + safe, "-out", csr],
                           check=True, capture_output=True)
            subprocess.run(["openssl", "x509", "-req", "-in", csr, "-CA", os.path.join(CA_DIR, "ca.crt"),
                            "-CAkey", os.path.join(CA_DIR, "ca.key"), "-CAcreateserial", "-days", "2",
                            "-sha256", "-extfile", ext, "-out", crt], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(crt, key)
    return context


def handle(conn, peer):
    try:
        conn.settimeout(5)
        head, rest = read_head(conn)
        if not head:
            return
        method, target, headers = parse_head(head)
        if method == "CONNECT":
            host = target.rsplit(":", 1)[0]
            record(kind="connect", host=target)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                context = leaf_context(host)
            except Exception as error:  # noqa: BLE001
                record(kind="tls_skipped", host=target, reason=type(error).__name__)
                context = None
            if context is None:
                return
            try:
                tls = context.wrap_socket(conn, server_side=True)
            except Exception as error:  # noqa: BLE001 - client refused our certificate
                record(kind="tls_refused", host=target, reason=type(error).__name__)
                return
            head, rest = read_head(tls)
            if head:
                method, path, headers = parse_head(head)
                body = read_body(tls, headers, rest)
                log_request("https", host, method, path, headers, body)
                fake_response(tls)
            tls.close()
            return
        body = read_body(conn, headers, rest)
        host = headers.get("host", "")
        log_request("http", host, method, target, headers, body)
        fake_response(conn)
    except Exception as error:  # noqa: BLE001
        record(kind="error", reason=type(error).__name__)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def handle_transparent_tls(conn, peer):
    names = {}

    def pick(sock, server_name, context):
        names["host"] = server_name or "unknown"
        try:
            leaf = leaf_context(names["host"])
            if leaf:
                sock.context = leaf
        except Exception as error:  # noqa: BLE001
            record(kind="tls_skipped", host=names["host"], reason=type(error).__name__)

    try:
        conn.settimeout(5)
        base = leaf_context("localhost")
        if base is None:
            record(kind="connect", host="unknown:443")
            return
        base.sni_callback = pick
        try:
            tls = base.wrap_socket(conn, server_side=True)
        except Exception as error:  # noqa: BLE001
            record(kind="connect", host=names.get("host", "unknown") + ":443")
            record(kind="tls_refused", host=names.get("host", "unknown"), reason=type(error).__name__)
            return
        host = names.get("host", "unknown")
        record(kind="connect", host=host + ":443")
        head, rest = read_head(tls)
        if head:
            method, path, headers = parse_head(head)
            log_request("https", headers.get("host", host), method, path, headers, read_body(tls, headers, rest))
            fake_response(tls)
        tls.close()
    except Exception as error:  # noqa: BLE001
        record(kind="error", reason=type(error).__name__)
    finally:
        try:
            conn.close()
        except OSError:
            pass


def listen(port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)
    return listener


def serve(listener, handler):
    while True:
        conn, peer = listener.accept()
        threading.Thread(target=handler, args=(conn, peer), daemon=True).start()


def dns_socket(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", port))
    return sock


def serve_dns(sock):
    while True:
        data, peer = sock.recvfrom(2048)
        try:
            labels, index = [], 12
            while index < len(data) and data[index]:
                length = data[index]
                labels.append(data[index + 1:index + 1 + length].decode("ascii", "replace"))
                index += 1 + length
            qtype = int.from_bytes(data[index + 1:index + 3], "big")
            name = ".".join(labels)
            record(kind="dns", host=name, qtype=qtype)
            question = data[12:index + 5]
            answer = b""
            count = 0
            if qtype == 1:  # A record -> 127.0.0.1
                answer = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x05\x00\x04\x7f\x00\x00\x01"
                count = 1
            header = data[:2] + b"\x81\x80" + b"\x00\x01" + count.to_bytes(2, "big") + b"\x00\x00\x00\x00"
            sock.sendto(header + question + answer, peer)
        except Exception as error:  # noqa: BLE001
            record(kind="error", reason="dns " + type(error).__name__)


def main():
    # Bind every listener first and say "ready" only once all of them hold their ports, so a trap
    # that can't listen (port taken, no permission) is never trusted.
    try:
        main_listener = listen(PORT)
        extra = []
        if "--transparent" in OPTIONS:
            http_port, tls_port = (int(p) for p in OPTIONS["--transparent"].split(","))
            extra += [(serve, listen(http_port), handle), (serve, listen(tls_port), handle_transparent_tls)]
        if "--dns" in OPTIONS:
            extra.append((serve_dns, dns_socket(int(OPTIONS["--dns"])), None))
    except OSError as error:
        record(kind="error", reason="trap could not listen: " + type(error).__name__)
        sys.exit(1)
    for loop, sock, handler in extra:
        threading.Thread(target=loop, args=(sock, handler) if handler else (sock,), daemon=True).start()
    record(kind="ready", port=PORT, tls=bool(CA_DIR), transparent="--transparent" in OPTIONS, dns="--dns" in OPTIONS)
    serve(main_listener, handle)


if __name__ == "__main__":
    main()
