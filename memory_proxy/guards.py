"""Small shared wire contract. No user-supplied source or identity fields."""

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass

BANK = re.compile(r"shared|workbench|project-[a-z0-9][a-z0-9-]{0,55}")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
DOCUMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._:-]{0,159}")
# A returned chunk ID can contain escaped separators such as ~5F. It is
# an evidence pointer, never a request path.
CHUNK = re.compile(r"(?:[A-Za-z0-9_.:-]|~[A-Fa-f0-9]{2}){1,300}")
TOKEN = re.compile("[0-9a-f]{64}")
SPEAKER = re.compile(
    r"(?:sara|user|assistant|developer|iris|sayaka|system)"
    r"\s*[:(]",
    re.I,
)
# A conservative backstop for short notes. This is not a secrets scanner.
EXCLUDE = re.compile(
    r"(?i)(?:bearer\s|-----begin|op://|://\S+@|"
    r"(?<!\w)(?:sk-|gh[pousr]_|xox[baprs]-|akia)[\w-]{8,}|"
    r"(?:password|secret|credential|api[_ -]?key|token|authorization)"
    r"\s*[:=]|(?:~|/users/|/home/|/private/)|"
    r"[\w+/=-]{48,}|\$\{|\x60{3}|<\|)"
)


class Refused(Exception):
    """Only the code can travel to a client or a log."""

    def __init__(self, status=403):
        self.status = status
        super().__init__("Memory request refused")


def require(condition, status=403):
    if not condition:
        raise Refused(status)


def fields(obj, *names):
    require(isinstance(obj, dict) and obj.keys() == set(names), 400)


def checked(value, pattern):
    require(isinstance(value, str) and pattern.fullmatch(value), 400)
    return value


def brief(value, limit=700):
    """Only a single short line. Exclude common credential and dump forms."""
    require(isinstance(value, str) and 0 < len(value) <= limit, 422)
    normalized = unicodedata.normalize("NFKC", value)
    require(
        normalized.strip()
        and not any(
            unicodedata.category(c) in {"Cf", "Cc", "Cs", "Zl", "Zp"}
            for c in normalized
        ),
        422,
    )
    prefix = "".join(c for c in normalized if unicodedata.category(c) != "Mn")
    prefix = re.sub(r"^[^\w]+", "", prefix)
    require(not SPEAKER.match(prefix) and not EXCLUDE.search(normalized), 422)
    return value.strip()


def excerpt(text, limit=4000):
    """Reject the entire response on suspect content, even in old sources."""
    require(isinstance(text, str) and 0 < len(text) <= limit, 422)
    require(
        text.strip()
        and not any(
            c != "\n"
            and unicodedata.category(c) in {"Cf", "Cc", "Cs", "Zl", "Zp"}
            for c in text
        ),
        422,
    )
    clean = unicodedata.normalize("NFKC", text)
    require(not EXCLUDE.search(clean), 422)
    return text


def digest(value):
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return sha(canonical)


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


@dataclass(frozen=True)
class Binding:
    principal: str
    bank: str
    host: str
    launcher: str
    engine: str
    live: bool
    write: bool
    expires: int

    @classmethod
    def parse(cls, item):
        fields(item, *cls.__annotations__)
        obj = cls(**item)
        for label in (obj.principal, obj.host, obj.launcher, obj.engine):
            checked(label, LABEL)
        checked(obj.bank, BANK)
        require(obj.engine in ("codex", "claude") and obj.launcher == "cli")
        require(type(obj.live) is bool and type(obj.write) is bool)
        require(type(obj.expires) is int and obj.expires > 0)
        return obj

    def public(self):
        return {k: v for k, v in vars(self).items() if k != "expires"}
