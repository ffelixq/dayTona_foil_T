"""Bait files with unique canary values, planted in the sandbox before untrusted code runs.

Every scan gets fresh canaries. They look like real credentials to a stealer's
regex but are not valid for any real service. The manifest that maps canaries
to files stays on the SafeRun server and is never written into the sandbox,
so a program can't read it to learn which values to avoid.

If any canary later shows up in outbound traffic, a command line or a file the
program wrote, that is proof the program handled the secret.
"""
from __future__ import annotations

import base64
import secrets
import string
from dataclasses import dataclass, field

_UPPER = string.ascii_uppercase + string.digits
_ALNUM = string.ascii_letters + string.digits


def _pick(alphabet: str, n: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


@dataclass(frozen=True)
class Bait:
    key: str          # short id, e.g. "aws"
    label: str        # plain-English name shown to users
    path: str         # path relative to $HOME, or "{project}/..." for the project folder
    canaries: tuple[str, ...]  # unique secret values inside the file
    content: str


@dataclass
class BaitKit:
    home: str
    project: str
    items: list[Bait] = field(default_factory=list)

    def files(self) -> dict[str, bytes]:
        """Absolute sandbox path -> file bytes, ready to upload."""
        return {self.resolve(item.path): item.content.encode() for item in self.items}

    def paths(self) -> list[str]:
        return [self.resolve(item.path) for item in self.items]

    def resolve(self, path: str) -> str:
        if path.startswith("{project}/"):
            return self.project.rstrip("/") + "/" + path[len("{project}/"):]
        return self.home.rstrip("/") + "/" + path

    def by_path(self) -> dict[str, Bait]:
        return {self.resolve(item.path): item for item in self.items}


    def find_in(self, text: str) -> list[Bait]:
        """Return every bait whose canary appears in text, raw or in a common encoding."""
        if not text:
            return []
        found = []
        lowered = text.lower()
        for item in self.items:
            if any(variant in text or variant.lower() in lowered
                   for canary in item.canaries for variant in encodings(canary)):
                found.append(item)
        return found


def encodings(value: str) -> list[str]:
    raw = value.encode()
    b64 = base64.b64encode(raw).decode()
    variants = [value, raw.hex(), b64.rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("="),
                value.replace("/", "%2F").replace("+", "%2B").replace("=", "%3D")]
    # Inside a longer base64 string the value can start at any of three byte
    # alignments. The middle of each alignment's encoding is stable.
    for shift in range(3):
        shifted = base64.b64encode(b"\0" * shift + raw).decode().rstrip("=")
        if len(shifted) > 16:
            variants.append(shifted[4:-4])
    return list(dict.fromkeys(v for v in variants if len(v) >= 12))


def make_kit(home: str, project: str) -> BaitKit:
    aws_id = "AKIA" + _pick(_UPPER, 16)
    aws_secret = _pick(_ALNUM + "/+", 40)
    openai = "sk-proj-" + _pick(_ALNUM, 48)
    github = "ghp_" + _pick(_ALNUM, 36)
    npm = "npm_" + _pick(_ALNUM, 36)
    stripe = "sk_live_" + _pick(_ALNUM, 32)
    password = _pick(_ALNUM, 14) + "!"
    bank_password = _pick(_ALNUM, 16)
    ssh_body = "\n".join(_pick(_ALNUM + "+/", 70) for _ in range(12))
    ssh_marker = ssh_body.splitlines()[3]
    wallet = " ".join(secrets.choice(_WORDS) for _ in range(12))

    items = [
        Bait("env", "your project's .env file (API keys)", "{project}/.env", (openai, stripe, password),
             f"OPENAI_API_KEY={openai}\nSTRIPE_SECRET_KEY={stripe}\n"
             f"DATABASE_URL=postgres://app:{password}@db.internal:5432/app\n"),
        Bait("home_env", "a .env file in your home folder", ".env", (github,), f"GITHUB_TOKEN={github}\n"),
        Bait("ssh", "your SSH private key", ".ssh/id_rsa", (ssh_marker,),
             "-----BEGIN OPENSSH PRIVATE KEY-----\n" + ssh_body + "\n-----END OPENSSH PRIVATE KEY-----\n"),
        Bait("aws", "your AWS credentials", ".aws/credentials", (aws_secret, aws_id),
             f"[default]\naws_access_key_id = {aws_id}\naws_secret_access_key = {aws_secret}\n"
             "region = ap-southeast-1\n"),
        Bait("npm", "your npm publish token", ".npmrc", (npm,), f"//registry.npmjs.org/:_authToken={npm}\n"),
        Bait("passwords", "a passwords file", "passwords.txt", (bank_password,),
             f"bank: demo.user / {bank_password}\nemail: not-a-real-password\n"),
        Bait("wallet", "a crypto wallet recovery phrase", ".config/wallet/seed.txt", (wallet,), wallet + "\n"),
    ]
    return BaitKit(home=home, project=project, items=items)


_WORDS = (
    "orbit velvet canyon harbor pencil meadow lantern quartz ember falcon violet cobalt "
    "summit thunder willow anchor pepper glacier saddle marble copper nectar ripple tundra"
).split()
