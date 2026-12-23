"""agent-hub: one MCP endpoint for several agents.

The hub holds upstream credentials. Each agent holds only its own hub
token. The hub maps the token to an agent name, shows and allows only that
agent's tools, and writes an argument-free audit line for every list and
call.

Usage:
    hub.py serve      [--config FILE]   run the hub
    hub.py check      [--config FILE]   validate the config, show agents
    hub.py reload     [--config FILE]   reload [agents]/[groups] (SIGHUP)
    hub.py devices list|revoke [ROLE] [--config FILE]
                                        manage approval device enrollment
    hub.py grants list|revoke [AGENT [GRANT_ID]] [--config FILE]
    hub.py agents cutoff AGENT [--config FILE]
    hub.py authorize  UPSTREAM [--config FILE]
                                        one-time OAuth sign-in (browser)
    hub.py tools      [UPSTREAM] [--config FILE]
                                        list upstream tools and their claims
    hub.py hash-token                   SHA-256 of a token read from stdin
    hub.py bridge --url URL (--token-env NAME | --keychain SERVICE)
                  [--account NAME] [--allow-remote]
                                        stdio-to-hub bridge for one agent

The config file is --config, else $AGENT_HUB_CONFIG, else
$XDG_CONFIG_HOME/agent-hub/hub.toml (~/.config/agent-hub/hub.toml).
"""

import os

# The hub must never hold a 1Password service-account token or other OP_*
# settings. The agent-hub script strips them before exec; this is a second
# guard.
for _name in [n for n in os.environ if n.startswith("OP_")]:
    os.environ.pop(_name, None)
# No update checks or other calls home.
os.environ.setdefault("FASTMCP_CHECK_FOR_UPDATES", "off")

import argparse  # noqa: E402
import asyncio  # noqa: E402
import base64  # noqa: E402
import collections  # noqa: E402
import datetime as dt  # noqa: E402
import fcntl  # noqa: E402
import getpass  # noqa: E402
import hashlib  # noqa: E402
import hmac  # noqa: E402
import html  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import math  # noqa: E402
import re  # noqa: E402
import signal  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import tomllib  # noqa: E402
import traceback  # noqa: E402
from contextlib import asynccontextmanager  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from pathlib import Path  # noqa: E402
from urllib.parse import quote, urlsplit  # noqa: E402

from cryptography.fernet import Fernet  # noqa: E402
from fastmcp import Client, FastMCP  # noqa: E402
from fastmcp.client.auth import OAuth  # noqa: E402
from fastmcp.client.transports import StreamableHttpTransport  # noqa: E402
from fastmcp.exceptions import ToolError, ValidationError  # noqa: E402
from fastmcp.server import create_proxy  # noqa: E402
from fastmcp.server.auth.auth import AccessToken, TokenVerifier  # noqa: E402
from fastmcp.server.dependencies import get_access_token  # noqa: E402
from fastmcp.server.middleware import Middleware  # noqa: E402
from fastmcp.server.providers.proxy import (  # noqa: E402
    FastMCPProxy,
    ProxyClient,
)
from key_value.aio.stores.filetree import (  # noqa: E402
    FileTreeStore,
    FileTreeV1CollectionSanitizationStrategy,
    FileTreeV1KeySanitizationStrategy,
)
from key_value.aio.wrappers.encryption import (  # noqa: E402
    FernetEncryptionWrapper,
)
from mcp.types import ToolAnnotations  # noqa: E402
from starlette.responses import HTMLResponse, JSONResponse, Response  # noqa: E402

import hindsight_tools  # noqa: E402
import mail_approvals  # noqa: E402
from apns import DEFAULT_KEY_READER  # noqa: E402
from approvals import (  # noqa: E402
    REQUEST_ACCESS_TOOL,
    DispatchAborted,
    check_argument_size,
)
from pilot_devices import (  # noqa: E402
    CONTROL_TOKEN,
    DEVICE_ROLES,
    control_token,
    device_command,
)

DENIED = "tool not available"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
QUERY_VALUE_RE = re.compile(r"([?&][^=&\s'\"<>]+?=)[^&\s'\"<>)\]]+")
BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")
MIN_TOKEN_LENGTH = 32
EXPIRY_WARNING_DAYS = 14

TOP_KEYS = {"hub", "upstreams", "groups", "agents", "approvals", "hindsight"}
HUB_KEYS = {
    "name", "host", "port", "path", "state_dir", "audit_log",
    "audit_max_bytes", "audit_backups", "oauth_key", "oauth_dir", "status",
    "external_url",
}
STATUS_KEYS = {"user", "password"}
UNIX_KEYS = {"unix_socket", "socket_uid", "bearer_file"}
UPSTREAM_KEYS = UNIX_KEYS | {
    "url", "headers", "auth", "callback_port", "scopes",
}
GROUP_KEYS = {"allow", "groups", "access"}
AGENT_KEYS = {"token_sha256", "groups", "allow", "expires", "read_only",
              "requestable_groups", "disabled", "memory_banks"}

log = logging.getLogger("agent-hub")


class SecretRedactor:
    """Scrub resolved secrets and URL query values from every log record."""

    def __init__(self):
        self._secrets: list[str] = []
        self._installed = False

    def add(self, secret: str, *, min_length: int = 4) -> None:
        if len(secret) < min_length:
            return
        candidates = {secret, quote(secret, safe="")}
        changed = False
        for item in candidates:
            if item and item not in self._secrets:
                self._secrets.append(item)
                changed = True
        if changed:
            self._secrets.sort(key=len, reverse=True)

    def scrub(self, text: str) -> str:
        for secret in self._secrets:
            if secret in text:
                text = text.replace(secret, "<REDACTED>")
        text = QUERY_VALUE_RE.sub(r"\1<REDACTED>", text)
        return BEARER_RE.sub("Bearer <REDACTED>", text)

    def _scrub_args(self, args):
        if isinstance(args, tuple):
            return tuple(
                self.scrub(a) if isinstance(a, str) else a for a in args)
        if isinstance(args, dict):
            return {
                k: self.scrub(v) if isinstance(v, str) else v
                for k, v in args.items()
            }
        return args

    def scrub_record(self, record) -> None:
        """Scrub one log record in place.

        Some formatters unpack record.args (uvicorn's access log expects a
        5-tuple), so msg and args stay as they are when nothing needs
        removing, and are rewritten value by value when that suffices.
        Only when a secret cannot be removed that way does the record
        collapse to a preformatted message with no args.
        """
        try:
            msg = record.getMessage()
        except Exception:
            msg = str(record.msg)
        clean = self.scrub(msg)
        if clean != msg:
            template = record.msg
            if isinstance(template, str):
                template = self.scrub(template)
            args = self._scrub_args(record.args)
            try:
                rebuilt = template % args if args else template
            except Exception:
                rebuilt = None
            if rebuilt == clean:
                record.msg, record.args = template, args
            else:
                record.msg, record.args = clean, ()
        if record.exc_info and record.exc_info != (None, None, None):
            tb = "".join(traceback.format_exception(*record.exc_info))
            record.msg = f"{clean}\n{self.scrub(tb).rstrip()}"
            record.args = ()
            record.exc_info = None
            record.exc_text = None
        elif record.exc_text:
            record.exc_text = self.scrub(record.exc_text)
        if record.stack_info:
            record.stack_info = self.scrub(record.stack_info)

    def install(self) -> None:
        if self._installed:
            return
        orig_factory = logging.getLogRecordFactory()
        redactor = self

        def factory(*args, **kwargs):
            record = orig_factory(*args, **kwargs)
            redactor.scrub_record(record)
            return record

        logging.setLogRecordFactory(factory)
        self._installed = True


REDACTOR = SecretRedactor()


# -- Configuration ----------------------------------------------------------


def default_config_path():
    env = os.environ.get("AGENT_HUB_CONFIG")
    if env:
        return Path(env).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(base).expanduser() / "agent-hub" / "hub.toml"


def default_state_dir():
    base = os.environ.get("XDG_STATE_HOME") or "~/.local/state"
    return Path(base).expanduser() / "agent-hub"


def _resolve_path(value, base):
    path = Path(value).expanduser()
    return path if path.is_absolute() else Path(base) / path


def resolve_paths(config, base, *, control_only=False):
    """Fill [hub] defaults and make its paths absolute.

    Relative paths are relative to BASE, the config file's directory. The
    state directory holds the OAuth store and the pid file; the audit log
    defaults to it too.
    """
    hub = config.setdefault("hub", {})
    if not isinstance(hub, dict):
        raise ValueError("[hub] must be a table")
    if "state_dir" in hub and not isinstance(hub["state_dir"], str):
        raise ValueError("[hub] state_dir must be a string")
    state = hub.get("state_dir")
    state = _resolve_path(state, base) if state else default_state_dir()
    hub["state_dir"] = str(state)
    if not control_only:
        for key in ("audit_log", "oauth_dir"):
            if key in hub and not isinstance(hub[key], str):
                raise ValueError(f"[hub] {key} must be a string")
        hub.setdefault("name", "agent-hub")
        hub.setdefault("host", "127.0.0.1")
        hub.setdefault("port", 18797)
        hub.setdefault("path", "/mcp")
        hub["audit_log"] = str(
            _resolve_path(hub.get("audit_log", state / "audit.jsonl"), base))
        hub["oauth_dir"] = str(
            _resolve_path(hub.get("oauth_dir", state / "oauth"), base))
    approvals = config.get("approvals")
    if isinstance(approvals, dict) and isinstance(
            directory := approvals.get("device_dir"), str) and directory:
        approvals["device_dir"] = str(_resolve_path(directory, base))
    return config


def load_config(path, *, control_only=False):
    path = Path(path).expanduser()
    with path.open("rb") as f:
        config = tomllib.load(f)
    return resolve_paths(config, path.resolve().parent,
                         control_only=control_only)


_SECRETS: dict[str, str] = {}


def env_secret(name):
    """Read a secret from the environment and remove it from os.environ.

    The value is kept in this process, so a variable referenced in several
    places (two upstreams sharing a key) resolves every time.
    """
    if name in _SECRETS:
        return _SECRETS[name]
    resolved = os.environ.pop(name, None)
    if not resolved:
        sys.exit(f"agent-hub: required env var {name} is unset")
    REDACTOR.add(resolved)
    _SECRETS[name] = resolved
    return resolved


def resolve_value(value):
    """Expand a configured value.

    `env:NAME` is the whole value from the environment; `${NAME}` inside a
    string (a URL with a token in its query, `Bearer ${NAME}`) is replaced.
    """
    if value.startswith("env:"):
        return env_secret(value[4:])
    return re.sub(r"\$\{([A-Z0-9_]+)\}", lambda m: env_secret(m[1]), value)


def expand_groups(groups_cfg, names, *, _stack=()):
    """Expand named exact-tool groups with cycle detection."""
    tools: set[str] = set()
    for name in names:
        if name in _stack:
            raise ValueError(f"group cycle involving {name!r}")
        if name not in groups_cfg:
            raise ValueError(f"unknown group {name!r}")
        spec = groups_cfg[name]
        tools.update(spec.get("allow", []))
        nested = spec.get("groups", [])
        if nested:
            tools.update(
                expand_groups(groups_cfg, nested, _stack=(*_stack, name))
            )
    return tools


def read_tools(config):
    """Tools the config classifies as read-only (groups with access=read)."""
    groups = config.get("groups", {})
    names = [g for g, spec in groups.items() if spec.get("access") == "read"]
    return expand_groups(groups, names)


def agent_allow(config, agent_spec):
    """Effective exact-tool allowlist for one agent (groups + allow).

    A read-only agent never gets more than the read-classified tools, even
    if validation were bypassed.
    """
    groups = config.get("groups", {})
    tools = (
        expand_groups(groups, agent_spec.get("groups", []))
        | set(agent_spec.get("allow", []))
    )
    if agent_spec.get("read_only"):
        tools &= read_tools(config)
    return tools


def token_hashes(spec):
    value = spec.get("token_sha256", [])
    return [value] if isinstance(value, str) else list(value)


def expiry_timestamp(value):
    """Epoch seconds at which a token stops working, or None.

    A TOML date means the start of that day in the hub's local time; a
    datetime without an offset is local time too.
    """
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        return value.timestamp()
    if isinstance(value, dt.date):
        return dt.datetime.combine(value, dt.time.min).timestamp()
    raise ValueError(f"not a TOML date or datetime: {value!r}")


def _check_keys(owner, spec, allowed):
    if not isinstance(spec, dict):
        raise ValueError(f"{owner} must be a table")
    unknown = sorted(set(spec) - allowed)
    if unknown:
        raise ValueError(f"{owner} has unknown keys: {', '.join(unknown)}")


def _check_tool_names(owner, tools, config):
    for tool in tools:
        if tool == REQUEST_ACCESS_TOOL:
            raise ValueError(f"{owner} uses reserved tool {tool!r}")
        if tool in hindsight_tools.TOOL_NAMES:
            if "hindsight" not in config:
                raise ValueError(f"{owner} allows {tool!r}, which needs "
                                 "[hindsight]")
            option = ("context_key" if tool in hindsight_tools.BOUND
                      else "api_key")
            if option not in config["hindsight"]:
                raise ValueError(f"{owner} allows {tool!r}, which needs "
                                 f"[hindsight] {option}")
            continue
        if "_" not in tool:
            raise ValueError(
                f"{owner} allow entry {tool!r} must be prefixed with "
                "'<upstream>_'"
            )
        upstream = tool.split("_", 1)[0]
        if upstream not in config["upstreams"]:
            raise ValueError(
                f"{owner} allows {tool!r}, but upstream {upstream!r} "
                "is not configured"
            )


def _validate_upstreams(config):
    upstreams = config.get("upstreams", {})
    for name, spec in upstreams.items():
        owner = f"upstream {name!r}"
        if name == REQUEST_ACCESS_TOOL.partition("_")[0]:
            raise ValueError(f"{owner} is reserved for {REQUEST_ACCESS_TOOL}")
        if name == "hindsight" and "hindsight" in config:
            raise ValueError(f"{owner} conflicts with [hindsight]")
        if "_" in name:
            raise ValueError(f"upstream name {name!r} must not contain '_'")
        _check_keys(owner, spec, UPSTREAM_KEYS)
        if not isinstance(spec.get("url"), str):
            raise ValueError(f"{owner} needs a url")
        if UNIX_KEYS.intersection(spec):
            if set(spec) != {"url"} | UNIX_KEYS:
                raise ValueError(
                    f"{owner} needs url, unix_socket, socket_uid and "
                    "bearer_file only"
                )
            uid = spec["socket_uid"]
            if type(uid) is not int or uid < 0:
                raise ValueError(f"{owner} needs an integer socket_uid")
            if not re.fullmatch(r"http://127[.]0[.]0[.]1:[0-9]{1,5}/mcp",
                                spec["url"]) or not urlsplit(spec["url"]).port:
                raise ValueError(f"{owner} needs a loopback HTTP MCP url")
            for key in ("unix_socket", "bearer_file"):
                path = spec[key]
                if (not isinstance(path, str) or "\0" in path
                        or not path.startswith("/") or path.startswith("//")
                        or ".." in Path(path).parts or not Path(path).name
                        or str(Path(path)) != path):
                    raise ValueError(f"{owner} needs an absolute {key} path")
            continue
        headers = spec.get("headers", {})
        if not isinstance(headers, dict) or not all(
            isinstance(v, str) for v in headers.values()
        ):
            raise ValueError(f"{owner} headers must be a table of strings")
        auth = spec.get("auth")
        if auth not in (None, "oauth"):
            raise ValueError(f"{owner} auth must be \"oauth\" or absent")
        if auth == "oauth":
            if not isinstance(spec.get("callback_port"), int):
                raise ValueError(f"{owner} needs an integer callback_port")
            if "oauth_key" not in config.get("hub", {}):
                raise ValueError(
                    f"{owner} uses OAuth, so [hub] needs oauth_key")


def _validate_groups(config):
    groups = config.get("groups", {})
    for gname, spec in groups.items():
        owner = f"group {gname!r}"
        if gname == REQUEST_ACCESS_TOOL:
            raise ValueError(f"{owner} is reserved")
        _check_keys(owner, spec, GROUP_KEYS)
        access = spec.get("access")
        if access not in (None, "read"):
            raise ValueError(f"{owner} access must be \"read\" or absent")
        tools = expand_groups(groups, [gname])
        _check_tool_names(owner, tools, config)
        if access == "read":
            for name in sorted(tools & hindsight_tools.WRITES):
                raise ValueError(f"read {owner} allows write tool {name}")
            for nested in spec.get("groups", []):
                if groups.get(nested, {}).get("access") != "read":
                    raise ValueError(
                        f"read group {gname!r} includes {nested!r}, which "
                        "is not a read group"
                    )


def _validate_agents(config):
    agents = config.get("agents", {})
    groups = config.get("groups", {})
    reads = read_tools(config)
    seen_hashes: dict[str, str] = {}
    for agent, spec in agents.items():
        owner = f"agent {agent!r}"
        if not CONTROL_TOKEN.fullmatch(agent):
            raise ValueError(f"{owner} name must use only ASCII letters, "
                             "digits, dots, underscores, or hyphens")
        _check_keys(owner, spec, AGENT_KEYS)
        hashes = token_hashes(spec)
        if not hashes:
            raise ValueError(f"{owner} needs token_sha256")
        for digest in hashes:
            if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
                raise ValueError(
                    f"{owner} token_sha256 must be 64 lowercase hex "
                    "characters"
                )
            if digest in seen_hashes:
                raise ValueError(
                    f"agents {seen_hashes[digest]!r} and {agent!r} share "
                    "the same token_sha256"
                )
            seen_hashes[digest] = agent
        try:
            expiry_timestamp(spec.get("expires"))
        except ValueError as exc:
            raise ValueError(
                f"{owner} expires must be a TOML date such as "
                "2027-01-31, not a string"
            ) from exc
        for key in ("read_only", "disabled"):
            if not isinstance(spec.get(key, False), bool):
                raise ValueError(f"{owner} {key} must be true or false")
        requestable = spec.get("requestable_groups", [])
        for name in requestable:
            if name not in groups:
                raise ValueError(f"{owner} requestable_groups: "
                                 f"unknown group {name!r}")
        tools = (
            expand_groups(groups, spec.get("groups", []))
            | set(spec.get("allow", []))
        )
        _check_tool_names(owner, tools, config)
        hindsight_tools.validate_binding(
            owner, spec, tools, expand_groups(groups, requestable),
        )
        if spec.get("read_only"):
            extra = sorted(tools - reads)
            if extra:
                raise ValueError(
                    f"read-only {owner} allows tools outside every read "
                    f"group: {', '.join(extra)}"
                )
            if extra := sorted(expand_groups(groups, requestable) - reads):
                raise ValueError(
                    f"read-only {owner} requestable_groups expands to tools "
                    f"outside every read group: {', '.join(extra)}"
                )


def _check_string_list(owner, key, value):
    if not isinstance(value, list) or not all(
        isinstance(v, str) for v in value
    ):
        raise ValueError(f"{owner} {key} must be a list of strings")


def _validate_shapes(config):
    """Presence and types, so later code never meets a surprise."""
    _check_keys("config", config, TOP_KEYS)
    for section in ("upstreams", "groups", "agents"):
        value = config.setdefault(section, {})
        if not isinstance(value, dict):
            raise ValueError(f"[{section}] must be a table")
    if not config["upstreams"] and "hindsight" not in config:
        raise ValueError("config needs at least one [upstreams.NAME]")
    hub = config.get("hub", {})
    _check_keys("[hub]", hub, HUB_KEYS)
    for key in ("name", "host", "path", "audit_log", "state_dir",
                "oauth_dir", "oauth_key", "external_url"):
        if key in hub and not isinstance(hub[key], str):
            raise ValueError(f"[hub] {key} must be a string")
    for key in ("port", "audit_max_bytes", "audit_backups"):
        if key in hub and (
            not isinstance(hub[key], int) or isinstance(hub[key], bool)
        ):
            raise ValueError(f"[hub] {key} must be an integer")
    if "port" in hub and not 0 < hub["port"] < 65536:
        raise ValueError("[hub] port must be between 1 and 65535")
    if "path" in hub and not hub["path"].startswith("/"):
        raise ValueError("[hub] path must start with /")
    if "external_url" in hub:
        external_origin(hub["external_url"])
    if "status" in hub:
        status = hub["status"]
        _check_keys("[hub.status]", status, STATUS_KEYS)
        if not isinstance(status.get("password"), str):
            raise ValueError("[hub.status] needs a password")
        if not isinstance(status.get("user", ""), str):
            raise ValueError("[hub.status] user must be a string")
    for kind in ("groups", "agents"):
        for name, spec in config[kind].items():
            owner = f"{kind[:-1]} {name!r}"
            if not isinstance(spec, dict):
                raise ValueError(f"{owner} must be a table")
            for key in ("allow", "groups"):
                if key in spec:
                    _check_string_list(owner, key, spec[key])
            if kind == "agents" and "token_sha256" in spec:
                value = spec["token_sha256"]
                if not isinstance(value, str):
                    _check_string_list(owner, "token_sha256", value)
            if kind == "agents" and "requestable_groups" in spec:
                _check_string_list(owner, "requestable_groups",
                                   spec["requestable_groups"])


def secret_literals(config):
    """Flag literal credentials and register available Hindsight keys."""
    def literal(value):
        return isinstance(value, str) and not (
            value.startswith("env:") or "${" in value)

    found = []
    hub = config.get("hub", {})
    if literal(hub.get("oauth_key")):
        found.append("[hub] oauth_key")
    if literal(hub.get("status", {}).get("password")):
        found.append("[hub.status] password")
    if "hindsight" in config:
        _hindsight_keys(config["hindsight"], required=False)
    for name, spec in config.get("upstreams", {}).items():
        for header, value in spec.get("headers", {}).items():
            if literal(value):
                found.append(f"upstream {name!r} header {header}")
        url = spec.get("url", "")
        if urlsplit(url).query and literal(url):
            found.append(f"upstream {name!r} url query")
    return found


def _hindsight_keys(spec, *, required=True):
    keys = {
        name: _hindsight_key({"api_key": spec[name]}, required=required)
        for name in ("api_key", "context_key") if name in spec
    }
    if (keys.get("context_key") is not None and
            keys["context_key"] == keys.get("api_key")):
        raise ValueError("Hindsight proxy keys must be distinct")
    if keys.get("context_key") is not None and not re.fullmatch(
        "[a-f0-9]{64}", keys["context_key"]
    ):
        raise ValueError("context_key must be 64 lowercase hex characters")
    return keys


def _hindsight_key(spec, *, required=True):
    def resolve_env(reference):
        name = reference[4:]
        if required or name in _SECRETS or os.environ.get(name):
            return resolve_value(reference)
        return None

    key = hindsight_tools.resolve_api_key(spec["api_key"], resolve_env,
                                          required=required)
    if key is not None:
        REDACTOR.add(key, min_length=1)
    return key


def validate_config(config):
    """Validate the whole config; raise ValueError on the first problem."""
    _validate_shapes(config)
    if "hindsight" in config:
        hindsight_tools.validate_config(config["hindsight"])
    _validate_upstreams(config)
    _validate_groups(config)
    _validate_agents(config)
    if "approvals" in config:
        approval = config["approvals"]
        _check_keys("[approvals]", approval,
                    {"host", "port", "device_dir", "key_reader", "agents",
                     "tls", "external_url"})
        gated = mail_approvals.gated_tools(config["upstreams"])
        if not gated and not any(spec.get("requestable_groups")
                                 for spec in config["agents"].values()):
            raise ValueError("[approvals] needs a gated upstream "
                             "(fastmail, todoist, or logseq)")
        for key in ("host", "device_dir"):
            if not isinstance(approval.get(key), str) or not approval[key]:
                raise ValueError(f"[approvals] needs {key}")
        try:
            host = ipaddress.ip_address(approval["host"])
        except ValueError:
            raise ValueError("[approvals] host must be an IP address") from None
        tls = approval.get("tls", True)
        if not isinstance(tls, bool):
            raise ValueError("[approvals] tls must be true or false")
        if not tls and not host.is_loopback:
            raise ValueError("[approvals] tls = false requires a loopback IP")
        if host.is_unspecified:
            raise ValueError("[approvals] must bind a specific interface")
        if "external_url" in approval:
            external_origin(approval["external_url"], section="approvals")
        port = approval.get("port")
        if (type(port) is not int or not 0 < port < 65536
                or port == config["hub"].get("port", 18797)):
            raise ValueError("[approvals] needs a separate TCP port")
        reader = approval.get("key_reader", DEFAULT_KEY_READER)
        if not isinstance(reader, str) or not Path(reader).is_absolute():
            raise ValueError("[approvals] key_reader must be an absolute path")
        if "agents" in approval:
            agents = approval["agents"]
            _check_string_list("[approvals]", "agents", agents)
            if len(agents) != len(set(agents)):
                raise ValueError("[approvals] needs distinct agents")
            holders = set()
            for name, spec in config["agents"].items():
                requestable = expand_groups(config["groups"],
                                           spec.get("requestable_groups", []))
                if tools := sorted(gated & (agent_allow(config, spec)
                                            | requestable)):
                    if name not in agents:
                        raise ValueError(
                            f"agent {name!r} needs approval for "
                            + ", ".join(tools))
                    holders.add(name)
            if extra := sorted(set(agents) - holders):
                raise ValueError(f"agent {extra[0]!r} has no gated tools")


def is_loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def external_origin(url, *, section="hub"):
    """The HTTPS origin of a listener outside this host.

    It must be https://HOST or https://HOST:PORT, with nothing after it.
    """
    if not isinstance(url, str):
        raise ValueError(f"[{section}] external_url must be a string")
    problem = f"[{section}] external_url must be https://HOST[:PORT]"
    if section == "approvals" and not re.fullmatch(
        r"https://(?:[a-z0-9._-]+|\[[0-9a-f:.]+\])(?::[0-9]+)?",
        url, flags=re.IGNORECASE | re.ASCII,
    ):
        raise ValueError(problem)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise ValueError(problem) from exc
    if (
        parts.scheme != "https" or not parts.hostname
        or parts.username is not None or parts.password is not None
        or parts.path not in ("", "/") or parts.query or parts.fragment
    ):
        raise ValueError(problem)
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}" + (f":{port}" if port not in (None, 443) else "")


def host_guard(config):
    """Host and Origin checks for every route of the HTTP app.

    A request must name the hub by a loopback address, the address it binds
    to, or the host of [hub] external_url; anything else gets 421
    Misdirected Request, which defeats DNS rebinding. The port in Host is
    not compared. A browser's Origin, when sent, must be the request's own
    origin or external_url's, else 403. This is fastmcp's guard in strict
    mode.
    """
    hosts, origins = [], []
    url = config["hub"].get("external_url")
    if url:
        origin = external_origin(url)
        hosts.append(urlsplit(origin).hostname)
        origins.append(origin)
    return {
        "host_origin_protection": True,
        "allowed_hosts": hosts,
        "allowed_origins": origins,
    }


# -- Audit and health -------------------------------------------------------


class Audit:
    def __init__(self, path, *, max_recent=100, max_bytes=10 * 1024 * 1024,
                 backups=5):
        self.path = Path(path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._max_bytes = max_bytes
        self._backups = backups
        self._recent: collections.deque[dict] = collections.deque(
            maxlen=max_recent
        )
        self._seed_recent()

    def _seed_recent(self):
        self._recent.extend(self.read_tail(self._recent.maxlen))

    def read_tail(self, max_lines=2000, max_bytes=512 * 1024):
        """Read a bounded window of audit records in write order."""
        lines = []
        with self._lock:
            for index in range(max(0, self._backups) + 1):
                if max_bytes <= 0 or len(lines) >= max_lines:
                    break
                path = self.path if index == 0 else Path(f"{self.path}.{index}")
                try:
                    with path.open("rb") as stream:
                        size = stream.seek(0, os.SEEK_END)
                        start = max(0, size - max_bytes)
                        partial = False
                        if start:
                            stream.seek(start - 1)
                            partial = stream.read(1) != b"\n"
                        else:
                            stream.seek(0)
                        data = stream.read(size - start)
                except OSError:
                    break
                max_bytes -= len(data)
                if partial:
                    _, _, data = data.partition(b"\n")
                lines.extend(
                    reversed(data.splitlines()[-(max_lines - len(lines)):])
                )
        events = []
        for line in reversed(lines):
            try:
                event = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if isinstance(event, dict):
                events.append(event)
        return events

    def _rotate_locked(self):
        if self._max_bytes <= 0 or not self.path.exists():
            return
        if self.path.stat().st_size < self._max_bytes:
            return
        for i in range(self._backups, 0, -1):
            src = self.path if i == 1 else Path(f"{self.path}.{i - 1}")
            dst = Path(f"{self.path}.{i}")
            if src.exists():
                os.replace(src, dst)

    def write(self, **fields):
        fields["ts"] = dt.datetime.now().astimezone().isoformat(
            timespec="milliseconds")
        line = json.dumps(fields, sort_keys=True) + "\n"
        with self._lock:
            self._rotate_locked()
            with self.path.open("a") as f:
                f.write(line)
            self._recent.append(dict(fields))

    def tail(self, n):
        with self._lock:
            items = list(self._recent)
        return list(reversed(items[-n:]))


class HubTokens(TokenVerifier):
    """Map a bearer token to an agent name by SHA-256 hash.

    An agent may list several hashes (to rotate without downtime) and an
    `expires` date after which none of them work.
    """

    def __init__(self, agents, audit=None, *, clock=time.time):
        super().__init__()
        self.audit = audit
        self.clock = clock
        self.cutoff_agents: set[str] = set()
        self.by_hash: dict[str, str] = {}
        self.expires: dict[str, float | None] = {}
        self._expired_logged: dict[str, float] = {}
        self.update(agents)

    def update(self, agents):
        self.by_hash = {
            digest: name
            for name, spec in agents.items()
            if not spec.get("disabled", False)
            for digest in token_hashes(spec)
        }
        self.expires = {
            name: expiry_timestamp(spec.get("expires"))
            for name, spec in agents.items()
        }

    def _note_expired(self, agent, now):
        # One audit line per agent per minute, not one per request.
        if self.audit is None:
            return
        if now - self._expired_logged.get(agent, 0) < 60:
            return
        self._expired_logged[agent] = now
        self.audit.write(
            agent=agent, method="auth", decision="deny", error="TokenExpired")

    async def verify_token(self, token):
        digest = hashlib.sha256(token.encode()).hexdigest()
        agent = None
        for known, name in self.by_hash.items():
            if hmac.compare_digest(digest, known):
                agent = name
        if agent is None or agent in self.cutoff_agents:
            return None
        now = self.clock()
        expires = self.expires.get(agent)
        if expires is not None and now >= expires:
            self._note_expired(agent, now)
            return None
        return AccessToken(
            token="hub",
            client_id=agent,
            scopes=[],
            expires_at=int(expires) if expires is not None else None,
        )


class Health:
    """Last success and last error per upstream, for the status page."""

    def __init__(self, names):
        self.state = {n: {"ok": None, "error": None} for n in names}

    def record_upstream(self, upstream, error):
        if upstream not in self.state:
            return
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        if error:
            self.state[upstream]["error"] = f"{stamp} {error}"
        else:
            self.state[upstream]["ok"] = stamp

    def record(self, tool, error):
        self.record_upstream(tool.split("_", 1)[0], error)


# -- Policy -----------------------------------------------------------------


@dataclass(frozen=True)
class Grant:
    grant_id: str
    agent: str
    group: str
    tools: frozenset[str]
    created_at: float
    expires_at: float
    device: str
    reason: str


class Policy(Middleware):
    """Deny by default. Exact tool names only.

    The hub's own read/write classification replaces whatever readOnlyHint
    an upstream claims: a tool is advertised as read-only only if a group
    with access = "read" contains it.
    """

    def __init__(self, allow_map, reads, audit, health, approvals=None,
                 tokens=None, *, agents=None, groups=None, clock=time.time):
        self.approvals = approvals
        self.tokens = tokens
        self.audit = audit
        self.health = health
        self.clock = clock
        self._grants: dict[str, Grant] = {}
        self.cutoff_agents = tokens.cutoff_agents if tokens else set()
        self.update(allow_map, reads, agents=agents, groups=groups)

    def update(self, allow_map, reads, *, agents=None, groups=None):
        self.allow = {n: set(tools) for n, tools in allow_map.items()}
        self.memory_banks = {
            name: tuple(s.get("memory_banks", ()))
            for name, s in (agents or {}).items()
        }
        self.reads = set(reads)
        self.read_only_agents = {
            agent for agent, spec in (agents or {}).items()
            if spec.get("read_only", False)
        }
        self.disabled_agents = {
            agent for agent, spec in (agents or {}).items()
            if spec.get("disabled", False)
        }
        self.requestable = {
            agent: frozenset(spec.get("requestable_groups", []))
            for agent, spec in (agents or {}).items()
        }
        self.group_tools = {
            name: frozenset(expand_groups(groups, [name]))
            for name in set().union(*self.requestable.values())
        }
        self._grants.clear()
        self.cutoff_agents.clear()

    def agent(self):
        token = get_access_token()
        return token.client_id if token else None

    def agent_enabled(self, agent):
        if (agent not in self.allow or agent in self.disabled_agents
                or agent in self.cutoff_agents):
            return False
        if self.tokens is not None:
            expires = self.tokens.expires.get(agent)
            if expires is not None and self.tokens.clock() >= expires:
                return False
        return True

    def _active_grants(self, now):
        for grant_id, grant in list(self._grants.items()):
            if grant.expires_at <= now:
                del self._grants[grant_id]
        return self._grants.values()

    def active_grants(self):
        now = self.clock()
        return [
            {"grant_id": grant.grant_id, "agent": grant.agent,
             "group": grant.group, "device": grant.device,
             "expires_at": grant.expires_at,
             "remaining_seconds": math.ceil(grant.expires_at - now),
             "tool_count": len(grant.tools)}
            for grant in self._active_grants(now)
        ]

    def revoke_grants(self, agent, grant_id=None):
        revoked = [grant for grant in self._active_grants(self.clock())
                   if grant.agent == agent
                   and grant_id in (None, grant.grant_id)]
        for grant in revoked:
            del self._grants[grant.grant_id]
        for grant in revoked:
            self.audit.write(method="grant", decision="revoked", agent=agent,
                             grant_id=grant.grant_id, group=grant.group,
                             device=grant.device)
        return [grant.grant_id for grant in revoked]

    def cutoff(self, agent):
        if agent not in self.allow:
            raise ValueError("unknown agent")
        self.cutoff_agents.add(agent)
        try:
            self.revoke_grants(agent)
        finally:
            if self.approvals is not None:
                self.approvals.cancel(self.audit, agent)
        self.audit.write(method="agent", decision="cutoff", agent=agent)

    def access_for(self, agent, tool):
        """Return authorization and the grant used, if any."""
        if not self.agent_enabled(agent):
            return False, None
        if tool == REQUEST_ACCESS_TOOL:
            return (self.approvals is not None
                    and bool(self.requestable.get(agent))), None
        if tool in self.allow[agent]:
            return True, None
        for grant in self._active_grants(self.clock()):
            if grant.agent == agent and tool in grant.tools:
                return True, grant
        return False, None

    def allowed(self, agent, tool):
        return self.access_for(agent, tool)[0]

    def approval_allowed(self, agent, tool):
        return self.allowed(agent, tool)

    def upstream_allowed(self, agent, upstream):
        if not self.agent_enabled(agent):
            return False
        prefix = f"{upstream}_"
        if any(tool.startswith(prefix) for tool in self.allow[agent]):
            return True
        return any(
            grant.agent == agent
            and any(tool.startswith(prefix) for tool in grant.tools)
            for grant in self._active_grants(self.clock())
        )

    def prepare_access_request(self, agent, arguments):
        group = arguments.get("group")
        if (not isinstance(group, str)
                or group not in self.requestable[agent]):
            raise ToolError(DENIED)
        duration = arguments.get("duration_minutes", 15)
        if type(duration) is not int or not 5 <= duration <= 60:
            raise ToolError("duration_minutes must be an integer from 5 to 60")
        reason = arguments.get("reason")
        if not isinstance(reason, str) or not 0 < len(reason.strip()) <= 200:
            raise ToolError("reason must contain 1 to 200 characters")
        if arguments.keys() - {"group", "reason", "duration_minutes"}:
            raise ToolError("Unexpected access request arguments")
        tools = self.group_tools[group]
        if tools <= self.allow[agent]:
            raise ToolError("All tools in this group are already allowed")
        fields = {"group": group, "duration_minutes": duration,
                  "reason": reason.strip()}
        review = {"action": "grant_access", "tools": sorted(tools), **fields}
        check_argument_size(review)
        return fields, review

    def activate_grant(self, identifier, call, device):
        agent = call["agent"]
        fields = call["arguments"]
        group = fields["group"]
        if (not self.approval_allowed(agent, REQUEST_ACCESS_TOOL)
                or group not in self.requestable[agent]):
            raise DispatchAborted("Access request is no longer authorized")
        tools = self.group_tools[group]
        if sorted(tools) != call["review"].get("tools"):
            raise DispatchAborted("Access request tools have changed")
        if agent in self.read_only_agents and not (tools <= self.reads):
            raise DispatchAborted("Read-only agent cannot activate write grant")
        duration = fields["duration_minutes"]
        now = self.clock()
        self._active_grants(now)
        grant = Grant(identifier, agent, group, tools, now,
                      now + duration * 60, device, fields["reason"])
        self.audit.write(method="grant", decision="granted", agent=agent,
                         grant_id=identifier, group=group,
                         duration_minutes=duration, device=device)
        self._grants[identifier] = grant

    def annotate(self, tool):
        """Replace the upstream's safety hints with the hub's own.

        A tool in a read group is read-only. Any other tool gets the MCP
        defaults for an unvouched tool: not read-only, destructive, not
        idempotent. The title and openWorldHint pass through.
        """
        if tool.name in self.reads:
            hints = {"read_only_hint": True}
        else:
            hints = {
                "read_only_hint": False,
                "destructive_hint": True,
                "idempotent_hint": False,
            }
        # These are MCP SDK v2 field names; readOnlyHint and friends are
        # only wire aliases, and model_copy(update=...) silently ignores
        # an alias.
        current = tool.annotations
        if current is None:
            annotations = ToolAnnotations(**hints)
        else:
            annotations = current.model_copy(update=hints)
        return tool.model_copy(update={"annotations": annotations})

    async def on_list_tools(self, context, call_next):
        agent = self.agent()
        if not self.agent_enabled(agent):
            self.audit.write(agent=agent, method="tools/list", decision="deny",
                             visible=0, total=0)
            return []
        tools = await call_next(context)
        visible = [
            self.annotate(t) for t in tools if self.allowed(agent, t.name)
        ]
        self.audit.write(
            agent=agent, method="tools/list", decision="allow",
            visible=len(visible), total=len(tools),
        )
        return visible

    async def on_call_tool(self, context, call_next):
        agent = self.agent()
        tool = context.message.name
        allowed, grant = self.access_for(agent, tool)
        if not allowed:
            self.audit.write(
                agent=agent, method="tools/call", tool=tool, decision="deny",
            )
            raise ToolError(DENIED)
        if tool == REQUEST_ACCESS_TOOL:
            try:
                arguments, review = self.prepare_access_request(
                    agent, context.message.arguments or {},
                )
            except ToolError:
                self.audit.write(agent=agent, tool=tool, method="tools/call",
                                 decision="deny", error="InvalidAccessRequest")
                raise
            self.queue_approval(agent, tool, arguments, review, grant)
        if self.approvals and self.approvals.requires(agent, tool):
            arguments = context.message.arguments or {}
            conditional = tool in self.approvals.conditional
            if not conditional:
                self.check_approval_cooldown(agent, tool)
            baseline = self.allow
            try:
                check_argument_size(arguments)
                required, review = await self.approvals.prepare(tool, arguments)
                # The review and classification can race with a policy reload.
                allowed, grant = self.access_for(agent, tool)
                if self.allow is not baseline or not allowed:
                    raise ToolError(DENIED)
            except ToolError:
                self.audit.write(agent=agent, tool=tool, method="tools/call",
                                 decision="deny", error="ApprovalReviewFailed")
                raise
            if required:
                if conditional:
                    self.check_approval_cooldown(agent, tool)
                self.queue_approval(agent, tool, arguments, review, grant)
        start = time.monotonic()
        error = None
        try:
            result = await call_next(context)
            if getattr(result, "is_error", False):
                error = "ToolResultError"
            return result
        except Exception as exc:
            error = type(exc).__name__
            raise
        finally:
            self.health.record(tool, error)
            self.audit.write(
                agent=agent, method="tools/call", tool=tool,
                decision="allow", error=error,
                ms=round((time.monotonic() - start) * 1000),
                **self.grant_audit_fields(grant),
            )

    @staticmethod
    def grant_audit_fields(grant):
        if grant is None:
            return {}
        return {"grant_id": grant.grant_id, "grant_group": grant.group}

    def queue_approval(self, agent, tool, arguments, review, grant):
        try:
            identifier = self.approvals.request(
                self.audit, agent, tool, arguments, review=review,
            )
        except ToolError:
            self.audit.write(agent=agent, tool=tool, method="tools/call",
                             decision="deny", error="ApprovalQueueRejected")
            raise
        if grant is not None or tool == REQUEST_ACCESS_TOOL:
            self.audit.write(agent=agent, tool=tool, method="tools/call",
                             decision="pending", request_id=identifier,
                             **self.grant_audit_fields(grant))
        raise ToolError(f"Approval pending: {identifier}. Do not retry.")

    def check_approval_cooldown(self, agent, tool):
        try:
            self.approvals.check_cooldown(agent, self.approvals.clock())
        except ToolError:
            self.audit.write(agent=agent, tool=tool, method="tools/call",
                             decision="deny", error="ApprovalCooldown")
            raise

    # Resources and prompts are off: list nothing, read nothing.
    async def on_list_resources(self, context, call_next):
        return []

    async def on_list_resource_templates(self, context, call_next):
        return []

    async def on_list_prompts(self, context, call_next):
        return []

    async def on_read_resource(self, context, call_next):
        raise ToolError(DENIED)

    async def on_get_prompt(self, context, call_next):
        raise ToolError(DENIED)


# -- Upstreams --------------------------------------------------------------


class ScopedOAuth(OAuth):
    """Client OAuth with two corrections to the MCP SDK (mcp 2.3).

    Scopes: during sign-in the SDK replaces the client's scopes with
    whatever the server advertises (WWW-Authenticate, then the resource
    metadata), so a configured `scopes = ["mcp:read"]` was silently
    widened. The configured scopes are put back just before the
    authorization URL is built.

    Refresh: the SDK refreshes before it has discovered the
    authorization server, and without discovered metadata it posts to
    `<origin>/token`. A hub restarted with stored tokens therefore sent
    every refresh to a guessed URL, which fails wherever the token
    endpoint lives elsewhere, and then demanded a new sign-in. Discovery
    runs first.
    """

    upstream_name = "<upstream>"
    pinned_scopes = None
    discovery_transport = None  # tests inject an httpx2 transport

    async def _perform_authorization(self):
        if self.pinned_scopes:
            self.context.client_metadata.scope = " ".join(self.pinned_scopes)
        return await super()._perform_authorization()

    async def _refresh_token(self):
        if self.context.oauth_metadata is None:
            try:
                await self._discover_metadata()
            except Exception as exc:  # noqa: BLE001
                log.warning(
                    "%s: metadata discovery before refresh failed: %s",
                    self.upstream_name, type(exc).__name__)
        return await super()._refresh_token()

    async def _discover_metadata(self):
        """Fill in the authorization server metadata, as the SDK's own
        flow would after a 401, using the SDK's helpers and checks."""
        import httpx2
        from mcp.client.auth import utils as u

        ctx = self.context
        async with httpx2.AsyncClient(
                transport=self.discovery_transport, timeout=30,
                follow_redirects=False) as http:
            for url in u.build_protected_resource_metadata_discovery_urls(
                    None, ctx.server_url):
                response = await http.send(u.create_oauth_metadata_request(url))
                prm = await u.handle_protected_resource_response(response)
                if prm:
                    await self._validate_resource_match(prm)
                    ctx.protected_resource_metadata = prm
                    ctx.auth_server_url = self._select_authorization_server(
                        [str(s) for s in prm.authorization_servers])
                    break
            expected = self._expected_issuer()
            if ctx.client_info is not None and not u.credentials_match_issuer(
                    ctx.client_info, expected, ctx.client_metadata_url):
                # Never send a refresh token to a different issuer.
                raise RuntimeError("authorization server changed")
            as_urls = u.build_oauth_authorization_server_metadata_discovery_urls
            for url in as_urls(ctx.auth_server_url, ctx.server_url):
                response = await http.send(u.create_oauth_metadata_request(url))
                ok, asm = await u.handle_auth_metadata_response(response)
                if not ok:
                    break
                if asm:
                    if ctx.auth_server_url is None and u.issuers_match(
                            str(asm.issuer), expected):
                        expected = str(asm.issuer)
                    u.validate_metadata_issuer(asm, expected)
                    ctx.oauth_metadata = asm
                    return


class HubOAuth(ScopedOAuth):
    """OAuth that never opens a browser from the running hub.

    A missing or revoked grant makes that one upstream fail with a clear
    message. Sign-in happens only through `hub.py authorize`.
    """

    async def redirect_handler(self, authorization_url):
        raise RuntimeError(
            f"upstream needs sign-in: run `hub.py authorize "
            f"{self.upstream_name}` on the hub's host"
        )


def token_store(config):
    hub = config["hub"]
    key = resolve_value(hub["oauth_key"])
    directory = Path(hub["oauth_dir"])
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Keys are upstream URLs; without sanitization their slashes become
    # nonexistent subdirectories and every write fails.
    store = FileTreeStore(
        data_directory=directory,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(
            directory),
        collection_sanitization_strategy=(
            FileTreeV1CollectionSanitizationStrategy(directory)),
    )
    return FernetEncryptionWrapper(store, fernet=Fernet(key.encode()))


def oauth_for(name, spec, store, client_name, interactive):
    cls = ScopedOAuth if interactive else HubOAuth
    auth = cls(
        client_name=client_name,
        token_storage=store,
        callback_port=spec["callback_port"],
        scopes=spec.get("scopes"),
    )
    auth.upstream_name = name
    auth.pinned_scopes = spec.get("scopes")
    return auth


class SharedClient:
    """One long-lived upstream session, reconnected on demand.

    Used for OAuth upstreams so that concurrent requests never race on a
    refresh-token rotation.
    """

    def __init__(self, make_client):
        self.make_client = make_client
        self.client = None
        self.lock = asyncio.Lock()

    async def _close_locked(self):
        if self.client is not None:
            old, self.client = self.client, None
            try:
                await old.close()
            except Exception:
                pass

    async def __call__(self):
        async with self.lock:
            if self.client is None or not self.client.is_connected():
                await self._close_locked()
                client = self.make_client()
                await client.__aenter__()
                self.client = client
            return self.client

    async def reset(self):
        async with self.lock:
            await self._close_locked()


class UpstreamGate(Middleware):
    """Per-upstream: skip unallowed agents, track health, reset OAuth."""

    def __init__(self, name, upstream_allowed, health, shared_client=None):
        self.name = name
        self.upstream_allowed = upstream_allowed
        self.health = health
        self.shared_client = shared_client

    async def on_list_tools(self, context, call_next):
        token = get_access_token()
        agent = token.client_id if token else None
        if not self.upstream_allowed(agent, self.name):
            return []
        try:
            tools = await call_next(context)
        except Exception as exc:
            if self.shared_client is None:
                self.health.record_upstream(self.name, type(exc).__name__)
                raise
            # A long-lived OAuth session can go stale when the access token
            # expires; the first list after that fails and the upstream
            # vanished from tools/list. Listing is idempotent: reconnect
            # (which refreshes the token) and retry once.
            await self.shared_client.reset()
            if not self.upstream_allowed(agent, self.name):
                return []
            try:
                tools = await call_next(context)
            except Exception as exc2:
                self.health.record_upstream(self.name, type(exc2).__name__)
                await self.shared_client.reset()
                raise
        self.health.record_upstream(self.name, None)
        return tools

    async def on_call_tool(self, context, call_next):
        token = get_access_token()
        # Internal approval review and dispatch use a server-side client.
        if token and not self.upstream_allowed(token.client_id, self.name):
            raise ToolError(DENIED)
        try:
            return await call_next(context)
        except ValidationError:
            raise
        except Exception:
            # An upstream's own tool errors come back as results, not
            # exceptions, so this is a transport or local failure. Starting
            # a fresh session is the cheap recovery; calls in flight on the
            # old one fail and the agent retries.
            if self.shared_client is not None:
                await self.shared_client.reset()
            raise


def _private_bearer(path):
    """Read a private bearer without following links or blocking on FIFOs."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise ValueError("expected a private, Hub-owned bearer file")
        raw = os.read(fd, 512)
    finally:
        os.close(fd)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{43}\n?", raw):
        raise ValueError("expected a 32-byte base64url bearer without padding")
    token = raw.rstrip(b"\n").decode("ascii")
    REDACTOR.add(token)
    return token


def _check_socket(path, uid):
    # Reject symlinked or replaceable directories, including ancestors.
    # A root-owned sticky temp directory may contain a private directory.
    for folder in reversed(path.parents):
        info = folder.lstat()
        sticky = (folder != path.parent and info.st_uid == 0
                  and info.st_mode & stat.S_ISVTX)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, uid)
                or (info.st_mode & 0o022 and not sticky)):
            raise ValueError("expected a protected Unix socket directory")
    if info.st_uid != uid:
        raise ValueError("unexpected socket directory owner")
    info = path.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != uid:
        raise ValueError("unexpected upstream socket type or owner")


def _unix_transport(spec):
    """Use the URL only for HTTP framing. Never fall back to a TCP listener."""
    import httpx2

    path = Path(spec["unix_socket"])

    def make_client(**kwargs):
        # The dedicated directory is controlled by the upstream account.
        # A missing socket is normal while a login service is stopped.
        _check_socket(path, spec["socket_uid"])
        token = _private_bearer(spec["bearer_file"])
        kwargs["headers"] = {"Authorization": f"Bearer {token}"}
        kwargs["follow_redirects"] = False
        kwargs.setdefault("timeout", httpx2.Timeout(30, read=300))
        return httpx2.AsyncClient(
            transport=httpx2.AsyncHTTPTransport(uds=str(path), trust_env=False),
            trust_env=False,
            **kwargs,
        )

    return StreamableHttpTransport(
        spec["url"], httpx_client_factory=make_client
    )


def upstream_proxy(name, spec, store, client_name="agent-hub"):
    headers = {k: resolve_value(v) for k, v in spec.get("headers", {}).items()}
    url = resolve_value(spec["url"])
    if spec.get("auth") == "oauth":
        auth = oauth_for(name, spec, store, client_name, interactive=False)

        def make_client():
            transport = StreamableHttpTransport(
                url, headers=headers or None, auth=auth
            )
            return Client(transport)

        shared = SharedClient(make_client)
        proxy = FastMCPProxy(
            client_factory=shared,
            name=name,
            mask_error_details=True,
            provider_error_strategy="raise",
        )
        return proxy, shared
    if "unix_socket" in spec:
        transport = _unix_transport(spec)
    else:
        transport = StreamableHttpTransport(url, headers=headers)
    # Never forward the agent's Authorization (its hub token) upstream, and
    # disable upstream-initiated roots, sampling, and elicitation callbacks.
    client = ProxyClient(
        transport,
        forward_incoming_headers=False,
        roots=None,
        sampling_handler=None,
        elicitation_handler=None,
    )
    proxy = create_proxy(
        client,
        name=name,
        mask_error_details=True,
        provider_error_strategy="raise",
    )
    return proxy, None


# -- Status page ------------------------------------------------------------


def status_route(hub, config, policy):
    status = config["hub"].get("status", {})
    password = resolve_value(status["password"]) if status else None
    expected_user = status.get("user", "admin")

    def authorized(request):
        if password is None:
            return False
        header = request.headers.get("authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(header[6:]).decode()
        except Exception:
            return False
        user, _, given = raw.partition(":")
        user_ok = hmac.compare_digest(user.encode(), expected_user.encode())
        pass_ok = hmac.compare_digest(given.encode(), password.encode())
        return user_ok and pass_ok

    @hub.custom_route("/status", methods=["GET"])
    @hub.custom_route("/status/timeline.json", methods=["GET"])
    async def status_page(request):
        headers = {"Cache-Control": "no-store"}
        if not password or not authorized(request):
            headers["WWW-Authenticate"] = 'Basic realm="agent-hub"'
            return Response(
                "authentication required", status_code=401, headers=headers,
            )
        if request.url.path.endswith("/timeline.json"):
            return JSONResponse(approval_status(
                policy.audit, policy.approvals, policy), headers=headers)
        return HTMLResponse(render_status(config, policy), headers=headers)


def audit_timestamp(value):
    if isinstance(value, str):
        try:
            stamp = dt.datetime.fromisoformat(value)
            if stamp.tzinfo is not None:
                return stamp
        except ValueError:
            pass
    return None


def elapsed_ms(start, end):
    if start is not None and end is not None and start <= end:
        return round((end - start).total_seconds() * 1000)
    return None


def approval_timeline(events):
    by_request = {}
    for event in events:
        identifier = event.get("request_id")
        if (event.get("method") in ("approval", "apns")
                and isinstance(identifier, str) and identifier):
            by_request.setdefault(identifier, []).append(event)
    timeline = []
    terminal = {"denied", "unauthorized", "expired", "cancelled", "aborted",
                "succeeded", "unknown"}
    states = terminal | {"pending", "approved", "dispatching"}
    for identifier, request_events in by_request.items():
        entry = dict.fromkeys(("agent", "tool", "call_sha256", "created_ts",
                               "device", "apns", "decision_ms", "dispatch_ms",
                               "total_ms"))
        entry.update(request_id=identifier, state="incomplete")
        created = None
        for event in request_events:
            decision = event.get("decision")
            if not isinstance(decision, str):
                continue
            if event["method"] == "apns":
                status = event.get("status")
                entry["apns"] = (
                    f"{decision} ({status})" if type(status) is int
                    else decision
                )
                continue
            for key in ("agent", "tool", "call_sha256"):
                if isinstance(value := event.get(key), str):
                    entry[key] = value[:12] if key == "call_sha256" else value
            state = decision
            if state not in states:
                continue
            entry["state"] = state
            stamp = audit_timestamp(event.get("ts"))
            if state == "pending" and created is None and stamp is not None:
                created = stamp
                entry["created_ts"] = event["ts"]
            if state in ("approved", "denied", "unauthorized"):
                device = event.get("device")
                if device in DEVICE_ROLES:
                    entry["device"] = device
                entry["decision_ms"] = elapsed_ms(created, stamp)
            if state in terminal:
                entry["total_ms"] = elapsed_ms(created, stamp)
            if state in ("succeeded", "unknown"):
                ms = event.get("ms")
                if type(ms) is int and ms >= 0:
                    entry["dispatch_ms"] = ms
        first_seen = audit_timestamp(request_events[0].get("ts"))
        stamp = created or first_seen
        timeline.append((stamp, entry))
    # Reverse write order breaks ties in older logs with second precision.
    timeline.reverse()
    earliest = dt.datetime.min.replace(tzinfo=dt.UTC)
    timeline.sort(key=lambda item: item[0] or earliest, reverse=True)
    return [entry for _, entry in timeline[:100]]


def approval_status(audit, approvals, policy=None):
    pending = []
    if approvals is not None:
        now = approvals.clock()
        approvals.expire(audit, now=now)
        pending = [
            {"request_id": identifier, "agent": item.agent, "tool": item.tool,
             "age_seconds": max(0, int(now - item.created_at))}
            for identifier, item in reversed(approvals.pending.items())
        ]
    timeline = approval_timeline(audit.read_tail())
    return {"pending": pending, "timeline": timeline,
            "active_grants": policy.active_grants() if policy else [],
            "cutoff_agents": sorted(policy.cutoff_agents) if policy else [],
            "disabled_agents": sorted(policy.disabled_agents) if policy else []}


def approval_marks(config):
    if "approvals" not in config:
        return {}
    return {
        t: " (a*)" if t in mail_approvals.CONDITIONALLY_GATED else " (a)"
        for t in mail_approvals.gated_tools(config["upstreams"])
    }


def _expiry_label(spec, now=None):
    expires = expiry_timestamp(spec.get("expires"))
    if expires is None:
        return "never"
    now = time.time() if now is None else now
    label = str(spec["expires"])
    if now >= expires:
        return f"{label} (expired)"
    if expires - now < EXPIRY_WARNING_DAYS * 86400:
        return f"{label} (soon)"
    return label


def render_status(config, policy):
    def e(value):
        return html.escape(str(value)) if value is not None else ""

    def approval_rows(items, keys):
        rows = []
        for item in items:
            identifier = item["request_id"]
            cells = "".join(f"<td>{e(item[key])}</td>" for key in keys)
            rows.append(f'<tr><td title="{e(identifier)}">'
                        f'{e(identifier[:8])}</td>{cells}</tr>')
        return "".join(rows)

    status = approval_status(policy.audit, policy.approvals, policy)
    pending = approval_rows(status["pending"], ("agent", "tool", "age_seconds"))
    timeline = approval_rows(status["timeline"], (
        "created_ts", "agent", "tool", "state", "device", "apns",
        "decision_ms", "dispatch_ms", "total_ms", "call_sha256",
    ))
    grants = "".join(
        "<tr>" + "".join(f"<td>{e(value)}</td>" for value in (
            grant["grant_id"], grant["agent"], grant["group"], grant["device"],
            dt.datetime.fromtimestamp(grant["expires_at"], dt.UTC).isoformat(),
            grant["remaining_seconds"], grant["tool_count"],
        )) + "</tr>"
        for grant in status["active_grants"]
    )
    reads = read_tools(config)
    marks = approval_marks(config)
    rows = []
    upstream_auth = {name: spec.get("auth", "header")
                     for name, spec in config["upstreams"].items()}
    if "hindsight" in config:
        upstream_auth["hindsight"] = "header"
    for name, auth in upstream_auth.items():
        state = policy.health.state.get(name, {})
        rows.append(
            f"<tr><td>{e(name)}</td><td>{e(auth)}</td>"
            f"<td>{e(state.get('ok') or '-')}</td>"
            f"<td>{e(state.get('error') or '-')}</td></tr>"
        )
    agents = []
    for name, spec in config["agents"].items():
        tools = ", ".join(
            e(t + marks.get(t, "") + ("" if t in reads else " (w)"))
            for t in sorted(agent_allow(config, spec))
        )
        groups = spec.get("groups", [])
        label = e(name)
        if groups:
            label += f"<br><small>({e(', '.join(groups))})</small>"
        modes = [label for label, enabled in (
            ("read-only", spec.get("read_only")),
            ("disabled", name in policy.disabled_agents),
            ("cut off", name in policy.cutoff_agents),
        ) if enabled]
        agents.append(
            f"<tr><td>{label}</td><td>{e(_expiry_label(spec))}</td>"
            f"<td>{', '.join(modes) or '-'}</td><td>{tools}</td></tr>"
        )
    events = []
    for ev in policy.audit.tail(100):
        events.append(
            f"<tr><td>{e(ev.get('ts', ''))}</td>"
            f"<td>{e(str(ev.get('agent')))}</td>"
            f"<td>{e(ev.get('method', ''))}</td>"
            f"<td>{e(ev.get('tool', ''))}</td>"
            f"<td>{e(ev.get('decision', ''))}</td>"
            f"<td>{e(str(ev.get('error') or ''))}</td>"
            f"<td>{e(str(ev.get('ms', '')))}</td></tr>"
        )
    title = e(config["hub"].get("name", "agent-hub"))
    return f"""<!doctype html><meta charset="utf-8">
<title>{title}</title>
<style>
body{{font:14px/1.4 ui-monospace,monospace;margin:1.5rem;max-width:80rem}}
table{{border-collapse:collapse;margin-bottom:2rem}}
td,th{{border-bottom:1px solid #ccc;padding:.25rem .75rem;text-align:left;
vertical-align:top}}
</style>
<h1>{title}</h1>
<p>Read-only. Policy lives in the hub's config file. Upstream health covers
this process since it started. (w) marks a tool outside every read group.
(a) requires device approval. (a*) requires it conditionally.</p>
<h2>Upstreams</h2>
<table><tr><th>name</th><th>auth</th><th>last ok</th><th>last error</th></tr>
{''.join(rows)}</table>
<h2>Agents</h2>
<table><tr><th>agent</th><th>expires</th><th>mode</th><th>baseline tools</th>
</tr>{''.join(agents)}</table>
<h2>Active Temporary Grants</h2>
<table><tr><th>grant</th><th>agent</th><th>group</th><th>device</th>
<th>expires (UTC)</th><th>remaining (s)</th><th>tools</th></tr>{grants}</table>
<h2>Pending Approvals</h2>
<table><tr><th>request</th><th>agent</th><th>tool</th><th>age (s)</th></tr>
{pending}</table>
<h2>Approval Timeline</h2>
<table><tr><th>request</th><th>created</th><th>agent</th><th>tool</th>
<th>state</th><th>device</th><th>APNs</th><th>decision (ms)</th>
<th>dispatch (ms)</th><th>total (ms)</th><th>call hash</th></tr>
{timeline}</table>
<h2>Last 100 events</h2>
<table><tr><th>time</th><th>agent</th><th>method</th><th>tool</th>
<th>decision</th><th>error</th><th>ms</th></tr>{''.join(events)}</table>
"""


# -- Assembly ---------------------------------------------------------------


def build(config, *, config_path=None, approvals=None):
    REDACTOR.install()
    resolve_paths(config, Path.cwd())
    validate_config(config)
    hub_cfg = config["hub"]
    audit = Audit(
        hub_cfg["audit_log"],
        max_bytes=hub_cfg.get("audit_max_bytes", 10 * 1024 * 1024),
        backups=hub_cfg.get("audit_backups", 5),
    )
    health_names = list(config["upstreams"])
    if "hindsight" in config:
        health_names.append("hindsight")
    health = Health(health_names)
    agents = config.get("agents", {})
    allow_map = {a: agent_allow(config, s) for a, s in agents.items()}
    needs_store = any(
        s.get("auth") == "oauth" for s in config["upstreams"].values())
    store = token_store(config) if needs_store else None
    tokens = HubTokens(agents, audit)
    policy = Policy(allow_map, read_tools(config), audit, health, approvals,
                    tokens, agents=agents, groups=config["groups"])
    shared_clients: list[SharedClient] = []

    def reload_policy():
        if not config_path:
            return False
        try:
            new_cfg = load_config(config_path)
            validate_config(new_cfg)
            for section in ("approvals", "hindsight"):
                if new_cfg.get(section) != config.get(section):
                    raise ValueError(f"changing {section} requires a hub "
                                     "restart")
        except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
            log.error("policy reload failed (keeping current policy): %s", exc)
            audit.write(
                agent="hub", method="policy/reload", decision="deny",
                error=type(exc).__name__,
            )
            return False
        for section in ("hub", "upstreams"):
            if new_cfg.get(section) != config.get(section):
                log.warning(
                    "policy reload: [%s] changed; restart the hub to apply "
                    "it", section,
                )
        new_agents = new_cfg.get("agents", {})
        new_allow = {a: agent_allow(new_cfg, s) for a, s in new_agents.items()}
        if policy.approvals is not None:
            policy.approvals.cancel(audit)
        for grant in policy.active_grants():
            audit.write(method="grant", decision="revoked",
                        agent=grant["agent"], grant_id=grant["grant_id"],
                        group=grant["group"], device=grant["device"],
                        reason="reload")
        for agent in sorted(policy.cutoff_agents):
            audit.write(method="agent", decision="cutoff_cleared", agent=agent)
        tokens.update(new_agents)
        policy.update(new_allow, read_tools(new_cfg), agents=new_agents,
                      groups=new_cfg["groups"])
        config["agents"] = new_agents
        config["groups"] = new_cfg.get("groups", {})
        audit.write(
            agent="hub", method="policy/reload", decision="allow",
            agents=len(new_agents),
        )
        log.info(
            "reloaded policy from %s (%d agents)", config_path, len(new_agents))
        return True

    @asynccontextmanager
    async def lifespan(_app):
        loop = asyncio.get_running_loop()
        sighup_installed = False
        if config_path and hasattr(signal, "SIGHUP"):
            # Signal handlers need the main thread of a Unix event loop;
            # anywhere else (tests, embedding) reload is just unavailable.
            try:
                loop.add_signal_handler(signal.SIGHUP, reload_policy)
                sighup_installed = True
            except (NotImplementedError, RuntimeError, ValueError):
                log.warning("SIGHUP reload unavailable in this process")
        try:
            yield
        finally:
            if sighup_installed:
                loop.remove_signal_handler(signal.SIGHUP)
            for sc in shared_clients:
                await sc.reset()

    hub = FastMCP(
        hub_cfg["name"],
        auth=tokens,
        mask_error_details=True,
        lifespan=lifespan,
    )
    proxies = {}
    for name, spec in config["upstreams"].items():
        proxy, shared = upstream_proxy(name, spec, store, hub_cfg["name"])
        proxies[name] = proxy
        if shared is not None:
            shared_clients.append(shared)
        gate = UpstreamGate(name, policy.upstream_allowed, health, shared)
        proxy.add_middleware(gate)
        hub.mount(proxy, namespace=name)
    if "approvals" in config:
        policy.approvals = mail_approvals.MailApprovals(proxies)
    if policy.approvals is not None:
        policy.approvals.dispatch_access = policy.activate_grant

        @hub.tool(name=REQUEST_ACCESS_TOOL)
        def request_access(group: str, reason: str, duration_minutes: int = 15):
            """Request device approval for temporary access to a tool group."""
            # Policy handles raw arguments before FastMCP can coerce them.
            raise ToolError(DENIED)

    if "hindsight" in config:
        hindsight = config["hindsight"]
        keys = _hindsight_keys(hindsight)
        if "api_key" in keys:
            hindsight_tools.register(hub, policy, hindsight, keys["api_key"],
                                     denied=DENIED)
        if "context_key" in keys:
            hindsight_tools.register_bound(
                hub, policy, hindsight, keys["context_key"], denied=DENIED,
            )
    hub.add_middleware(policy)
    status_route(hub, config, policy)
    hub.reload_policy = reload_policy
    return hub


# -- Commands ---------------------------------------------------------------


def _pid_file(config):
    return Path(config["hub"]["state_dir"]) / "hub.pid"


def _claim_pid_file(config):
    """Write our pid and hold an exclusive lock on the file while we run.

    The lock is what `reload` trusts: a pid file nobody holds locked is
    stale, whatever pid it names. It also stops a second hub from starting
    on the same state directory.
    """
    path = _pid_file(config)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        sys.exit(f"agent-hub: another hub holds {path}")
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()}\n".encode())
    return path, fd


def _locked_pid(path):
    """The pid in PATH if a running process holds its lock, else None."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            text = os.pread(fd, 32, 0).decode().strip()
            return int(text) if text.isdigit() else None
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        os.close(fd)


def serve(config, config_path):
    try:
        hub = build(config, config_path=config_path)
    except ValueError as exc:
        sys.exit(f"agent-hub: {exc}")
    h = config["hub"]
    if not is_loopback(h["host"]):
        log.warning(
            "serving plain HTTP on %s; hub tokens cross the network in "
            "clear text unless TLS terminates in front of the hub", h["host"],
        )
    pid_file, pid_fd = _claim_pid_file(config)
    previous_term_handler = None
    try:
        options = dict(host=h["host"], port=h["port"], path=h["path"],
                       show_banner=False, **host_guard(config))
        if "approvals" in config:
            # Uvicorn re-raises SIGTERM after stopping MCP. Let the outer
            # context close the other listeners before the process exits.
            if (threading.current_thread() is threading.main_thread()
                    and signal.getsignal(signal.SIGTERM) == signal.SIG_DFL):
                def exit_on_term(signum, _frame):
                    raise SystemExit(128 + signum)

                previous_term_handler = signal.signal(
                    signal.SIGTERM, exit_on_term)
            policy = next(m for m in hub.middleware if isinstance(m, Policy))
            asyncio.run(mail_approvals.serve(
                hub, options, config["approvals"], policy))
        else:
            hub.run(transport="http", **options)
    finally:
        try:
            pid_file.unlink()
        except OSError:
            pass
        os.close(pid_fd)
        if previous_term_handler is not None:
            signal.signal(signal.SIGTERM, previous_term_handler)


def check(config, *, now=None):
    try:
        validate_config(config)
        literals = secret_literals(config)
    except ValueError as exc:
        print(f"invalid: {exc}", file=sys.stderr)
        return 1
    status = 0
    marks = approval_marks(config)
    for name, spec in config.get("agents", {}).items():
        label = _expiry_label(spec, now)
        tools = agent_allow(config, spec)
        mode = " read-only" if spec.get("read_only") else ""
        if spec.get("disabled"):
            mode += " [disabled]"
        print(f"{name}: {len(tools)} tools{mode}, expires {label}")
        if requestable := spec.get("requestable_groups"):
            print("  requestable_groups: " + ", ".join(requestable))
        if gated := sorted(tools & marks.keys()):
            print("  " + ", ".join(t + marks[t] for t in gated))
        if "(expired)" in label:
            status = 1
    for where in literals:
        print(f"warning: {where} is a literal; use env:NAME or ${{NAME}}",
              file=sys.stderr)
    print(f"ok: {len(config.get('agents', {}))} agents, "
          f"{len(config.get('upstreams', {}))} upstreams")
    return status


def reload_running(config, *, timeout=5.0):
    pid_file = _pid_file(config)
    pid = _locked_pid(pid_file)
    if pid is None:
        print(f"reload: no running hub holds {pid_file}", file=sys.stderr)
        return 1
    command = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "command="],
        capture_output=True, text=True, check=False,
    ).stdout
    if "hub.py" not in command or "serve" not in command:
        print(f"reload: pid {pid} is not a running hub", file=sys.stderr)
        return 1
    audit_path = Path(config["hub"]["audit_log"])
    offset = audit_path.stat().st_size if audit_path.exists() else 0
    os.kill(pid, signal.SIGHUP)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(0.2)
        if not audit_path.exists():
            continue
        size = audit_path.stat().st_size
        with audit_path.open() as f:
            f.seek(offset if size >= offset else 0)
            for line in f:
                if '"policy/reload"' not in line:
                    continue
                print(f"reload: pid {pid}: {line.strip()}")
                return 0 if '"decision": "allow"' in line else 1
    print("reload: no policy/reload line in the audit log", file=sys.stderr)
    return 1


async def authorize(config, name):
    spec = config["upstreams"].get(name)
    if spec is None or spec.get("auth") != "oauth":
        sys.exit(f"agent-hub: upstream {name!r} is not an OAuth upstream")
    hub = config["hub"]
    auth = oauth_for(
        name, spec, token_store(config), hub["name"], interactive=True)
    url = resolve_value(spec["url"])
    transport = StreamableHttpTransport(url, auth=auth)
    async with Client(transport) as client:
        tools = await client.list_tools()
    granted = getattr(auth.context.current_tokens, "scope", None)
    print(f"{name}: signed in; {len(tools)} tools visible upstream; "
          f"granted scope: {granted or 'not stated'}")
    wanted = set(spec.get("scopes") or [])
    if wanted and granted and not set(granted.split()) <= wanted:
        print(f"{name}: warning: the server granted more than the "
              f"configured scopes {sorted(wanted)}", file=sys.stderr)


async def list_upstream_tools(config, only=None):
    """Print every upstream tool with the upstream's own read-only claim.

    For writing groups: the claim is the upstream's word, not the hub's.
    """
    upstreams = config["upstreams"]
    if only is not None and only not in upstreams:
        sys.exit(f"agent-hub: no upstream {only!r}")
    selected = {
        n: s for n, s in upstreams.items() if only is None or n == only}
    store = None
    if any(s.get("auth") == "oauth" for s in selected.values()):
        store = token_store(config)
    claims = {True: "claims read-only", False: "claims writes", None: "-"}
    reads = read_tools(config)
    status = 0
    for name, spec in selected.items():
        proxy, shared = upstream_proxy(name, spec, store, config["hub"]["name"])
        try:
            async with Client(proxy) as client:
                tools = await client.list_tools()
        except Exception as exc:
            print(f"{name}: {type(exc).__name__}", file=sys.stderr)
            status = 1
            continue
        finally:
            if shared is not None:
                await shared.reset()
        for tool in sorted(tools, key=lambda t: t.name):
            full = f"{name}_{tool.name}"
            hint = tool.annotations.read_only_hint if tool.annotations else None
            hub_says = "read group" if full in reads else "-"
            print(f"{full}\t{claims[hint]}\t{hub_says}")
            if full in reads and hint is False:
                print(f"warning: {full} is in a read group but the upstream "
                      "says it writes", file=sys.stderr)
    return status


def hash_token(stream=None):
    stream = sys.stdin if stream is None else stream
    if stream.isatty():
        token = getpass.getpass("token: ")
    else:
        token = stream.read()
    token = token.rstrip("\r\n")
    if len(token) < MIN_TOKEN_LENGTH:
        print(
            f"hash-token: a token needs at least {MIN_TOKEN_LENGTH} "
            "characters", file=sys.stderr,
        )
        return 1
    print(hashlib.sha256(token.encode()).hexdigest())
    return 0


def bridge_url_ok(url, allow_remote=False):
    """Where the bridge may send its token.

    By default only to a hub on this machine. The URL lives in the
    client's config, which the client's agent can often edit, so a remote
    hub needs --allow-remote on the command line as well as https.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https"):
        return False
    if is_loopback(parts.hostname or ""):
        return True
    return allow_remote and parts.scheme == "https"


def bridge_token(args):
    if args.token_env:
        token = os.environ.pop(args.token_env, None)
        if not token:
            sys.exit(f"agent-hub bridge: {args.token_env} is unset")
        return token
    command = [
        "/usr/bin/security", "find-generic-password", "-s", args.keychain,
    ]
    if args.account:
        command += ["-a", args.account]
    command.append("-w")
    result = subprocess.run(
        command, capture_output=True, text=True, check=False)
    token = result.stdout.rstrip("\n")
    if result.returncode != 0 or not token:
        sys.exit(
            f"agent-hub bridge: no keychain item for service "
            f"{args.keychain!r}"
        )
    return token


def bridge(url, token):
    """Serve the hub over stdio for one agent, holding that agent's token.

    For clients that can start a local command but can only pass a hub
    token as a literal header in a config file.
    """
    REDACTOR.add(token)
    transport = StreamableHttpTransport(
        url, headers={"Authorization": f"Bearer {token}"})
    client = ProxyClient(
        transport,
        forward_incoming_headers=False,
        roots=None,
        sampling_handler=None,
        elicitation_handler=None,
    )
    proxy = create_proxy(client, name="agent-hub")
    proxy.run(transport="stdio", show_banner=False)


def _parser():
    parser = argparse.ArgumentParser(
        prog="hub.py",
        description="One MCP endpoint for several agents.",
    )

    def with_config(p):
        p.add_argument(
            "--config", type=Path, default=argparse.SUPPRESS,
            help="config file (default: $AGENT_HUB_CONFIG or "
            "~/.config/agent-hub/hub.toml)",
        )
        return p

    with_config(parser)
    sub = parser.add_subparsers(dest="command", required=True)
    with_config(sub.add_parser("serve", help="run the hub"))
    with_config(sub.add_parser("check", help="validate the config"))
    with_config(sub.add_parser("reload", help="reload agents and groups"))
    p = sub.add_parser("devices", help="manage enrolled approval devices")
    devices = p.add_subparsers(dest="device_action", required=True)
    with_config(devices.add_parser("list", help="show device key fingerprints"))
    revoke = devices.add_parser("revoke", help="revoke an enrolled role")
    with_config(revoke).add_argument("role", choices=DEVICE_ROLES)
    p = sub.add_parser("grants", help="manage temporary access grants")
    grants = p.add_subparsers(dest="grant_action", required=True)
    with_config(grants.add_parser("list", help="show active grants"))
    revoke = grants.add_parser("revoke", help="revoke grants for an agent")
    with_config(revoke).add_argument("agent", type=control_token)
    revoke.add_argument("grant_id", nargs="?", type=control_token)
    p = sub.add_parser("agents", help="manage live agent access")
    agents = p.add_subparsers(dest="agent_action", required=True)
    cutoff = agents.add_parser("cutoff", help="cut off an agent until reload")
    with_config(cutoff).add_argument("agent", type=control_token)
    p = with_config(sub.add_parser("authorize", help="OAuth sign-in"))
    p.add_argument("upstream")
    p = with_config(sub.add_parser("tools", help="list upstream tools"))
    p.add_argument("upstream", nargs="?")
    sub.add_parser("hash-token", help="SHA-256 of a token on stdin")
    p = sub.add_parser("bridge", help="stdio bridge for one agent")
    p.add_argument("--url", required=True, help="the hub's MCP URL")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--token-env", metavar="NAME",
                        help="read the token from this variable")
    source.add_argument("--keychain", metavar="SERVICE",
                        help="read the token from the macOS keychain")
    p.add_argument("--account", help="keychain account name")
    p.add_argument("--allow-remote", action="store_true",
                   help="allow an https hub on another machine")
    return parser


def main(argv=None):
    REDACTOR.install()
    args = _parser().parse_args(argv)
    # httpx logs full request URLs at INFO; some upstream URLs carry keys.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    if args.command == "hash-token":
        return hash_token()
    if args.command == "bridge":
        if not bridge_url_ok(args.url, args.allow_remote):
            sys.exit(
                "agent-hub bridge: the hub must be on this machine, or "
                "use https and --allow-remote")
        bridge(args.url, bridge_token(args))
        return 0
    path = getattr(args, "config", None) or default_config_path()
    control_only = args.command in ("devices", "grants", "agents")
    try:
        config = load_config(path, control_only=control_only)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
        sys.exit(f"agent-hub: cannot read {path}: {exc}")
    if args.command == "check":
        return check(config)
    if args.command == "reload":
        return reload_running(config)
    if control_only:
        try:
            directory = None
            if "approvals" in config:
                settings = config["approvals"]
                if not isinstance(settings, dict):
                    raise ValueError("[approvals] must be a table")
                device_dir = settings.get("device_dir")
                if not isinstance(device_dir, str) or not device_dir:
                    raise ValueError("[approvals] needs device_dir")
                directory = Path(device_dir)
            elif args.command == "devices":
                raise ValueError("[approvals] is not configured")
            pid_file = _pid_file(config)

            def running():
                return _locked_pid(pid_file) is not None

            if args.command == "grants":
                command = ["grants", args.grant_action]
                if args.grant_action == "revoke":
                    command.append(args.agent)
                    if args.grant_id is not None:
                        command.append(args.grant_id)
                result = device_command(directory, " ".join(command),
                                        hub_running=running)
                print(json.dumps(result))
            elif args.command == "agents":
                device_command(directory, f"agents cutoff {args.agent}",
                               hub_running=running)
                print(f"Cut off {args.agent}.")
            elif args.device_action == "list":
                devices = device_command(directory, "list", hub_running=running)
                for role, fingerprints in devices.items():
                    print(f"{role}  read {fingerprints['read']}  "
                          f"approve {fingerprints['approve']}")
                if not devices:
                    print("No enrolled devices.")
            else:
                device_command(directory, f"revoke {args.role}",
                               hub_running=running)
                print(f"Revoked {args.role}.")
        except (OSError, ValueError) as exc:
            print(f"{args.command}: {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command in ("authorize", "tools"):
        try:
            validate_config(config)
        except ValueError as exc:
            sys.exit(f"agent-hub: {exc}")
        if args.command == "tools":
            return asyncio.run(list_upstream_tools(config, args.upstream))
        asyncio.run(authorize(config, args.upstream))
        return 0
    serve(config, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
