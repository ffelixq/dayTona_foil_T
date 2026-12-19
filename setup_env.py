"""Create a local SafeRun .env using hidden prompts. Python 3.11+, no dependencies."""
import getpass
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
import warnings

ROOT = Path(__file__).resolve().parent
KEYS = ("DAYTONA_API_KEY", "QWEN_API_KEY", "NOSANA_API_KEY",
        "ALOOK_WEBHOOK_URL", "ALOOK_VERIFICATION_KEY")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def choose_model(key):
    request = Request("https://inference.nosana.com/v1/models",
                      headers={"Authorization": "Bearer " + key})
    with build_opener(NoRedirect()).open(request, timeout=10) as response:
        models = json.loads(response.read(1_000_000))["data"]
    for item in models:
        name = item.get("id", "")
        if (item.get("available", True) and re.fullmatch(r"[\w./:+-]+", name)
                and not re.search("embed|rerank|whisper|tts", name, re.I)):
            return name
    raise ValueError("No active chat model")


def prompt(name):
    while True:
        value = getpass.getpass(name + " (Enter skips): ").strip()
        if not value:
            return ""
        if not re.fullmatch(r"[\x21-\x7e]+", value) or any(c in value for c in "'\\$#"):
            print("Invalid characters. Paste only the raw credential.")
            continue
        if name == "ALOOK_WEBHOOK_URL":
            try:
                url = urlsplit(value)
                if (url.scheme != "https" or url.netloc != "alook.ai"
                        or not url.path.startswith("/api/webhooks/bot/")):
                    raise ValueError()
            except ValueError:
                print("Expected the private HTTPS bot trigger link from alook.ai.")
                continue
        return value


def main():
    target = ROOT / ".env"
    if target.exists() or target.is_symlink():
        sys.exit("Existing .env preserved. No changes made.")
    if not sys.stdin.isatty():
        sys.exit("Run in a private interactive terminal.")
    warnings.simplefilter("error", getpass.GetPassWarning)
    template = (ROOT / ".env.example").read_text(encoding="utf-8")
    print("Live mode uses credits when checks run. Setup only queries Nosana's model list.")
    values = {name: prompt(name) for name in KEYS}
    if values["NOSANA_API_KEY"]:
        while True:
            try:
                values["NOSANA_MODEL"] = choose_model(values["NOSANA_API_KEY"])
                break
            except Exception:
                print("Model list unavailable. Check network and inference:use permission.")
                values["NOSANA_API_KEY"] = prompt("NOSANA_API_KEY")
                if not values["NOSANA_API_KEY"]:
                    break
    for name, value in values.items():
        if template.splitlines().count(name + "=") != 1:
            sys.exit("Check .env.example for missing or duplicate field " + name)
        if value:
            template = template.replace("\n" + name + "=\n", "\n" + name + "='" + value + "'\n")
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(template)
    print("Created local .env. Skipped providers remain unconfigured. No live checks run.")


if __name__ == "__main__":
    main()
