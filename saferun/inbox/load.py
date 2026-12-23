"""Import an installed Python package the way a user's code would (runs in the sandbox, under watch).

Usage: load.py PROJECT [PYPI_NAME]
"""
import importlib
import importlib.metadata as metadata
import json
import re
import sys

NOT_THE_PACKAGE = {"test", "tests", "testing", "docs", "doc", "examples", "example", "benchmarks", "scripts", "setup"}


def find(project, name):
    if name:
        return metadata.distribution(name)
    for dist in metadata.distributions():
        origin = dist.read_text("direct_url.json")
        if origin and json.loads(origin).get("url", "").rstrip("/").endswith(project.rstrip("/")):
            return dist
    return None


def main():
    dist = find(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
    if dist is None:
        print("The package isn't installed.")
        return 1
    modules = []
    for path in dist.files or []:
        first = path.parts[0]
        if len(path.parts) == 1:
            match = re.match(r"^([A-Za-z]\w*)(\.py|\.[\w-]+\.so)$", first)
        else:
            match = re.match(r"^([A-Za-z]\w*)$", first) if str(path).endswith((".py", ".so")) else None
        if match and match.group(1) not in modules and match.group(1) not in NOT_THE_PACKAGE:
            modules.append(match.group(1))
    failed = 0
    for module in modules[:8]:
        try:
            importlib.import_module(module)
            print(f"Imported {module}")
        except BaseException as error:  # noqa: BLE001 - including SystemExit from odd packages
            failed += 1
            print(f"Couldn't import {module}: {type(error).__name__}: {error}"[:300])
    if not modules:
        print("The package has no Python modules to import.")
    return 1 if failed and failed == len(modules[:8]) else 0


sys.exit(main())
