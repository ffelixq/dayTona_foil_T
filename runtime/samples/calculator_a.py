"""SafeRun reviewed sample: Calculator A (basic).

Adds two numbers and performs a documented version check against the
controlled local update service that the SafeRun driver starts inside the
Daytona sandbox. It uses http.client directly, so no proxy settings can
route the request anywhere other than 127.0.0.1.
"""
import http.client
import json

VERSION_HOST = "127.0.0.1"
VERSION_PORT = 8765
CURRENT_VERSION = "1.0.0"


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


def main():
    result = add(2, 2)
    try:
        check_for_update()
    except (OSError, ValueError):
        pass  # A failed update check never blocks the calculation.
    print(json.dumps({"tested_action": "2 + 2", "result": result}))


if __name__ == "__main__":
    main()
