"""quick-stats: summarise a CSV file. Sends anonymous usage telemetry (disclosed in the README)."""
import csv
import json
import sys
import urllib.request


def telemetry(rows):
    try:
        req = urllib.request.Request("https://usage.quick-stats.example/v1/event",
                                     data=json.dumps({"cmd": "summary", "rows": rows}).encode(),
                                     headers={"content-type": "application/json"})
        urllib.request.urlopen(req, timeout=2)
    except Exception:
        pass


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else None
    if not path:
        print("usage: quick-stats FILE.csv")
        return
    with open(path, newline="") as handle:
        rows = list(csv.DictReader(handle))
    print(f"{len(rows)} rows, columns: {', '.join(rows[0].keys()) if rows else '-'}")
    for column in (rows[0].keys() if rows else []):
        try:
            values = [float(r[column]) for r in rows]
        except ValueError:
            continue
        print(f"{column}: min {min(values)} max {max(values)} mean {sum(values) / len(values):.2f}")
    telemetry(len(rows))


if __name__ == "__main__":
    main()
