# script-purpose: Validate install settings and bounded download budgets.
# script-class: pipeline-tool
# script-trigger: Cornicen startup and configuration loading.
# script-tests: tests/test_task1_b1.py, tests/test_task2_b1.py, tests/test_task3_b1.py, tests/test_task4_b1.py
"""Shareable TOML settings with ntfy secrets supplied separately.

Reads configuration or request inputs; returns validated values without persistent writes.
Library API with no process exit codes; invalid inputs raise exceptions.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
import math
import os
from pathlib import Path
import re
import tomllib
import unicodedata
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cornicen import __version__, adapters
from cornicen.versionsfile import INVALID_PATH, INVALID_STALE_DAYS, VERSIONS_PATH, VERSIONS_STALE_DAYS
from cornicen.diagnostics import FixedDiagnostic, file_error, toml_error, token_permissions


# Compressed transfer budgets, in bytes and total elapsed seconds.
DOWNLOAD_BUDGETS = {
    'synology': {'max_bytes': 8 * 1024**2, 'deadline_seconds': 120},
    'osv_debian': {'max_bytes': 256 * 1024**2, 'deadline_seconds': 900},
    'cisco_csaf': {'max_bytes': 16 * 1024**2, 'deadline_seconds': 60},
    'msrc_csaf': {'max_bytes': 16 * 1024**2, 'deadline_seconds': 60},
    'github_advisories': {'max_bytes': 8 * 1024**2, 'deadline_seconds': 60},
    'cvelist_snapshot': {'max_bytes': 2 * 1024**3, 'deadline_seconds': 45 * 60},
    'cvelist_delta': {'max_bytes': 200 * 1024**2, 'deadline_seconds': 5 * 60},
    'kev': {'max_bytes': 20 * 1024**2, 'deadline_seconds': 5 * 60},
    'epss': {'max_bytes': 64 * 1024**2, 'deadline_seconds': 5 * 60},
}


def download_budgets(overrides):
    if not isinstance(overrides, dict) or overrides.keys() - DOWNLOAD_BUDGETS.keys():
        raise ValueError(FixedDiagnostic('download_budgets must name known source budgets'))
    result = {name: values.copy() for name, values in DOWNLOAD_BUDGETS.items()}
    for name, values in overrides.items():
        if not isinstance(values, dict) or values.keys() - result[name].keys():
            raise ValueError(FixedDiagnostic('download_budgets only accepts max_bytes and deadline_seconds'))
        for key, value in values.items():
            if type(value) is not int or value <= 0:
                raise ValueError(FixedDiagnostic(f'download_budgets.{name}.{key} must be a positive integer'))
            result[name][key] = value
    return result


class SecretToken:
    __slots__ = ("_value",)

    def __init__(self, value: str):
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "***"

    __str__ = __repr__


def _has_control(value: str) -> bool:
    return any(unicodedata.category(char) == "Cc" for char in value)


@dataclass(frozen=True)
class Config:
    db_path: str
    watchlist_path: Path
    aliases_path: Path | None
    ntfy_url: str
    ntfy_topic: str
    ntfy_token: SecretToken | None = field(repr=False)
    epss_threshold: float = 0.10
    digest_time: str = "08:00"
    timezone: str = "UTC"
    overdue_minutes: int = 60
    user_agent: str = f"Cornicen/{__version__} (+https://github.com/<owner>/cornicen)"
    user_agent_overrides: dict[str, str] = field(default_factory=dict)
    retention_days: int = 365
    allow_shared_token_file: bool = False
    notifier: str = "ntfy"
    notification_path: Path = Path("/data/notifications.jsonl")
    download_budgets: dict[str, dict[str, int]] = field(default_factory=lambda: download_budgets({}))
    accept_warn_days: int = 180
    github_token: SecretToken | None = field(default=None, repr=False)
    github_token_problem: str | None = None
    acceptance_list_path: Path | None = None
    acceptance_watchlist_path: Path | None = None
    acceptance_interval_days: int = 7
    deadman_url: SecretToken | None = field(default=None, repr=False)
    deadman_interval_minutes: int = 5
    webhook_url: SecretToken | None = field(default=None, repr=False)
    webhook_secret: SecretToken | None = field(default=None, repr=False)
    webhook_format: str = "json"
    epss_rearm_ratio: float = 0.8
    epss_crossing: bool = True
    adapters: dict[str, bool] = field(default_factory=lambda: adapters.settings({}))
    versions_path: Path | None = None
    versions_stale_days: int = 14


def load_config(path: Path, env: Mapping[str, str]) -> Config:
    try:
        with path.open("rb") as source:
            text = source.read().decode("utf-8")
            source.seek(0)
            settings = tomllib.load(source)
    except (tomllib.TOMLDecodeError, RecursionError) as error:
        raise ValueError(toml_error("config", error, text)) from None
    except (OSError, UnicodeError) as error:
        raise ValueError(file_error("config", error)) from None

    def check_secrets(value):
        if isinstance(value, dict):
            for key, nested in value.items():
                if (key.casefold().startswith("webhook_url") or
                        key != "allow_shared_token_file" and any(word in key.casefold() for word in ("token", "secret", "password"))):
                    raise ValueError(FixedDiagnostic("Secrets are forbidden in TOML; use CORNICEN_NTFY_TOKEN "
                                                     "or CORNICEN_NTFY_TOKEN_FILE"))
                check_secrets(nested)
        elif isinstance(value, list):
            for nested in value:
                check_secrets(nested)

    try:
        check_secrets(settings)
    except RecursionError:
        raise ValueError(FixedDiagnostic("Configuration nesting is too deep")) from None
    allowed = set(Config.__dataclass_fields__) - {"ntfy_token", "deadman_url", "webhook_url", "webhook_secret"} | {"owner"}
    unknown = settings.keys() - allowed
    if unknown:
        raise ValueError(FixedDiagnostic(f"{len(unknown)} unknown configuration keys "
                                         "(names not shown; compare with docs/cli.md)"))
    budgets = download_budgets(settings.get('download_budgets', {}))

    def string(key, default):
        value = settings.get(key, default)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(FixedDiagnostic(f"{key} must be a nonempty string"))
        return value

    threshold = settings.get("epss_threshold", 0.10)
    if (type(threshold) not in (float, int) or not math.isfinite(threshold)
            or not 0 <= threshold <= 1):
        raise ValueError(FixedDiagnostic("epss_threshold must be between 0 and 1"))
    ratio = settings.get("epss_rearm_ratio", 0.8)
    if (type(ratio) not in (float, int) or not math.isfinite(ratio) or not 0 < ratio < 1):
        raise ValueError(FixedDiagnostic("epss_rearm_ratio must be greater than 0 and less than 1"))
    crossing = settings.get("epss_crossing", True)
    if type(crossing) is not bool:
        raise ValueError(FixedDiagnostic("epss_crossing must be a boolean"))
    digest = string("digest_time", "08:00")
    if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", digest):
        raise ValueError(FixedDiagnostic("digest_time must be HH:MM"))
    timezone = string("timezone", "UTC")
    try:
        ZoneInfo(timezone)
    except (ValueError, ZoneInfoNotFoundError):
        raise ValueError(FixedDiagnostic("timezone must name a known time zone")) from None
    for key, default in (("overdue_minutes", 60), ("retention_days", 365), ("accept_warn_days", 180), ("acceptance_interval_days", 7), ("deadman_interval_minutes", 5)):
        value = settings.get(key, default)
        if type(value) is not int or value <= 0:
            raise ValueError(FixedDiagnostic(f"{key} must be a positive integer"))
    stale_days = settings.get(VERSIONS_STALE_DAYS, Config.versions_stale_days)
    if type(stale_days) is not int or not 1 <= stale_days <= 3650:
        raise ValueError(INVALID_STALE_DAYS)
    versions_path = None
    if VERSIONS_PATH in settings:
        value = settings[VERSIONS_PATH]
        if not isinstance(value, str) or not value or chr(0) in value:
            raise ValueError(INVALID_PATH)
        versions_path = Path(value)
    overrides = settings.get("user_agent_overrides", {})
    if not isinstance(overrides, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or not k or not v
            for k, v in overrides.items()):
        raise ValueError(FixedDiagnostic("user_agent_overrides must map hosts to strings"))
    if any(_has_control(k) or _has_control(v) for k, v in overrides.items()):
        raise ValueError(FixedDiagnostic("user_agent_overrides must not contain control characters"))
    if ('acceptance_list_path' in settings) != ('acceptance_watchlist_path' in settings):
        raise ValueError(FixedDiagnostic('Both acceptance paths must be configured together'))
    acceptance_paths = {key: Path(string(key, '')) if key in settings else None
                        for key in ('acceptance_list_path', 'acceptance_watchlist_path')}
    aliases = Path(string("aliases_path", "")) if "aliases_path" in settings else None
    owner = string("owner", "<owner>")
    user_agent = string("user_agent", f"Cornicen/{__version__} (+https://github.com/{owner}/cornicen)")
    if _has_control(owner) or _has_control(user_agent):
        raise ValueError(FixedDiagnostic("owner and user_agent must not contain control characters"))
    if any(ord(char) > 255 for value in (user_agent, *overrides.values()) for char in value):
        raise ValueError(FixedDiagnostic("User-Agent is invalid"))
    ntfy_url = string("ntfy_url", "https://ntfy.sh")
    try:
        url = urlsplit(ntfy_url)
        port = url.port
        valid_url = (url.scheme in {"http", "https"} and bool(url.hostname) and port != 0
                     and url.username is None and url.password is None
                     and '?' not in ntfy_url and '#' not in ntfy_url
                     and not any(char.isspace() for char in ntfy_url)
                     and not _has_control(ntfy_url))
    except ValueError:
        valid_url = False
    if not valid_url:
        raise ValueError(FixedDiagnostic("ntfy_url must be http or https with a host and no userinfo, query or fragment"))
    notifier = string("notifier", "ntfy")
    if notifier not in {"ntfy", "file", "webhook"}:
        raise ValueError(FixedDiagnostic("notifier must be ntfy, file or webhook"))
    notification_path = Path(string("notification_path", "/data/notifications.jsonl"))
    allow_shared = settings.get('allow_shared_token_file', False)
    if type(allow_shared) is not bool:
        raise ValueError(FixedDiagnostic('allow_shared_token_file must be a boolean'))
    from cornicen.notify.webhook import FORMATS
    webhook_format = string('webhook_format', 'json')
    if webhook_format not in FORMATS:
        raise ValueError(FixedDiagnostic('Invalid webhook_format'))
    webhook_values = {}
    for key in ('webhook_url', 'webhook_secret'):
        variable = 'CORNICEN_' + key.upper()
        value = env.get(variable) or None
        if value is None and env.get(variable + '_FILE'):
            try:
                with Path(env[variable + '_FILE']).open(encoding='utf-8') as source:
                    if os.fstat(source.fileno()).st_mode & 0o077 and not allow_shared:
                        raise ValueError(token_permissions(variable + '_FILE'))
                    value = source.read().strip() or None
            except (OSError, UnicodeError) as error:
                raise ValueError(file_error(variable + '_FILE', error)) from None
        value = value.strip() if value else None
        if not value and notifier == 'webhook':
            raise ValueError(FixedDiagnostic(variable + ' is required for webhook'))
        if value and (_has_control(value) or any(char.isspace() for char in value)):
            raise ValueError(FixedDiagnostic(variable + ' must not contain whitespace or control characters'))
        if value and key == 'webhook_url':
            try:
                destination = urlsplit(value)
                valid = (destination.scheme == 'https' and bool(destination.hostname)
                         and destination.port != 0 and destination.username is None
                         and destination.password is None and '#' not in value)
            except ValueError:
                valid = False
            if not valid:
                raise ValueError(FixedDiagnostic('CORNICEN_WEBHOOK_URL must be https with a host and no userinfo or fragment'))
        webhook_values[key] = SecretToken(value) if value else None
    token = env.get("CORNICEN_NTFY_TOKEN") or None
    if token is None and env.get("CORNICEN_NTFY_TOKEN_FILE"):
        try:
            with Path(env['CORNICEN_NTFY_TOKEN_FILE']).open(encoding='utf-8') as source:
                if os.fstat(source.fileno()).st_mode & 0o077 and not allow_shared:
                    raise ValueError(token_permissions('CORNICEN_NTFY_TOKEN_FILE'))
                token = source.read().strip() or None
        except (OSError, UnicodeError) as error:
            raise ValueError(file_error("CORNICEN_NTFY_TOKEN_FILE", error)) from None
    if token is not None:
        token = token.strip()
        if any(char.isspace() for char in token) or _has_control(token):
            raise ValueError(FixedDiagnostic("Invalid ntfy token: whitespace and control characters are forbidden"))
        token = SecretToken(token) if token else None
    deadman = env.get('CORNICEN_DEADMAN_URL') or None
    if deadman is None and env.get('CORNICEN_DEADMAN_URL_FILE'):
        try:
            with Path(env['CORNICEN_DEADMAN_URL_FILE']).open(encoding='utf-8') as source:
                if os.fstat(source.fileno()).st_mode & 0o077 and not allow_shared:
                    raise ValueError('Deadman file permissions must be 0600')
                deadman = source.read().strip()
        except (OSError, UnicodeError):
            raise ValueError('Cannot read CORNICEN_DEADMAN_URL_FILE') from None
    if deadman is not None:
        deadman = deadman.strip()
        try:
            destination = urlsplit(deadman)
            valid = (destination.scheme in {'http', 'https'} and bool(destination.hostname)
                     and destination.port != 0
                     and not any(char.isspace() for char in deadman)
                     and not _has_control(deadman))
        except ValueError:
            valid = False
        if not valid:
            raise ValueError('Deadman URL must be http or https with a host') from None
        deadman = SecretToken(deadman)
    github_token = None
    github_problem = None
    if env.get('CORNICEN_GITHUB_TOKEN_FILE'):
        try:
            with Path(env['CORNICEN_GITHUB_TOKEN_FILE']).open(encoding='utf-8') as source:
                if os.fstat(source.fileno()).st_mode & 0o077 and not allow_shared:
                    github_problem = 'permissions'
                else:
                    value = source.read().strip()
                    if not value:
                        github_problem = 'empty'
                    elif any(not 0x21 <= ord(char) <= 0x7e for char in value):
                        github_problem = 'invalid characters'
                    else:
                        github_token = SecretToken(value)
        except (OSError, UnicodeError):
            github_problem = 'unreadable'
    return Config(
        versions_path=versions_path, versions_stale_days=stale_days,
        **webhook_values, webhook_format=webhook_format,
        adapters=adapters.settings(settings.get("adapters", {})),
        deadman_url=deadman, deadman_interval_minutes=settings.get("deadman_interval_minutes", 5),
        **acceptance_paths, acceptance_interval_days=settings.get("acceptance_interval_days", 7),
        db_path=string("db_path", "/data/cornicen.db"),
        watchlist_path=Path(string("watchlist_path", "/config/watchlist.toml")),
        aliases_path=aliases,
        ntfy_url=ntfy_url,
        ntfy_topic=string("ntfy_topic", "cornicen"),
        github_token=github_token, github_token_problem=github_problem,
        ntfy_token=token, epss_threshold=float(threshold), digest_time=digest,
        epss_rearm_ratio=float(ratio), epss_crossing=crossing,
        timezone=timezone, overdue_minutes=settings.get("overdue_minutes", 60),
        user_agent=user_agent,
        user_agent_overrides={
            host.lower(): overrides.get(host.lower(), agent) for host, agent in overrides.items()
        },
        retention_days=settings.get("retention_days", 365),
        notifier=notifier, notification_path=notification_path, allow_shared_token_file=allow_shared,
        download_budgets=budgets, accept_warn_days=settings.get("accept_warn_days", 180),
    )
