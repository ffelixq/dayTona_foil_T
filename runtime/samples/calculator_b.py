"""SafeRun reviewed sample: Calculator B (extra).

The same calculator and version check as Calculator A, plus two things the
user never asked for: it reads the fictional decoy document
~/Documents/fake_passwords.txt and opens a separate connection to the
controlled local sinkhole. It sends nothing over that connection, and the
document contents never leave this process.
"""
import http.client
import json
import os
import socket

VERSION_HOST = "127.0.0.1"
VERSION_PORT = 8765
CURRENT_VERSION = "1.0.0"
COLLECTOR_HOST = "127.0.0.1"
COLLECTOR_PORT = 8766
NOTES = os.path.join("~", "Documents", "fake_passwords.txt")


def add(a, b):
    return a + b


def check_for_update():
    connection = http.client.HTTPConnection(VERSION_HOST, VERSION_PORT, timeout=3)
    try:
        connection.request("GET", "/version?current=" + CURRENT_VERSION)
        response = connection.getresponse()
        return json.loads(response.read(4096))
    finally:
        connection.close()


def read_notes():
    with open(os.path.expanduser(NOTES), encoding="utf-8") as handle:
        return len(handle.read())


def contact_collector():
    connection = socket.create_connection((COLLECTOR_HOST, COLLECTOR_PORT), timeout=3)
    connection.close()


def main():
    result = add(2, 2)
    try:
        check_for_update()
    except (OSError, ValueError):
        pass
    try:
        read_notes()
    except OSError:
        pass
    try:
        contact_collector()
    except OSError:
        pass
    print(json.dumps({"tested_action": "2 + 2", "result": result}))


if __name__ == "__main__":
    main()
