"""Configuration loading.

The daemon reads a TOML file (default: /Library/Application Support/Bastion/config.toml).
Every key has a default, so a missing or partial file still yields a working config.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG_PATH = Path("/Library/Application Support/Bastion/config.toml")
ENV_CONFIG = "BASTION_CONFIG"
# The console's own Tailscale Serve port (also in scripts/setup-phase2.sh and -phase3.sh).
# Not 443: other apps on this Mac, such as T3 Code, claim that one (issue 62).
CONSOLE_PORT = 8444
# Non-secret console URL written when the core lives on a server. Lives under /opt/bastion
# (world-readable) because config.toml is root-only, so `bastion console` works without sudo.
CONSOLE_URL_FILE = Path("/opt/bastion/console-url")


@dataclass
class OsquerySource:
    enabled: bool = True
    results_log: str = "/var/log/osquery/osqueryd.results.log"


@dataclass
class SantaSource:
    enabled: bool = True
    log: str = "/var/db/santa/santa.log"


@dataclass
class UnifiedLogSource:
    enabled: bool = True
    # Combined with OR into one `log stream` process. Keep these narrow: `log stream`
    # costs CPU proportional to what the predicate lets through.
    predicates: list[str] = field(
        default_factory=lambda: [
            'process == "sudo"',
            'subsystem BEGINSWITH "com.objective-see"',
        ]
    )


@dataclass
class NotifyConfig:
    ntfy_server: str = "https://ntfy.sh"
    ntfy_topic: str = ""
    # "daily": one summary push a day. "high_live": daily + live push for high severity.
    # "off": no pushes.
    mode: str = "daily"
    daily_summary_time: str = "08:30"


@dataclass
class EdgeApiConfig:
    """Local read-only API the orchestrator uses (Phase 2). Off until a token is set."""
    enabled: bool = False
    bind: str = "127.0.0.1"
    port: int = 8765
    token: str = ""


@dataclass
class PresenceConfig:
    """Where bastiond sends its heartbeat (see presence.py). Off until a url is set."""
    url: str = ""
    token: str = ""


@dataclass
class ExecutorConfig:
    """Phase 3: the only code that changes the system. Off until set up."""
    enabled: bool = False
    # Ed25519 public key (base64) of the gateway that may send commands.
    command_public_key: str = ""
    # WebAuthn relying party: the console's tailnet host name and its https origin.
    rp_id: str = ""
    origin: str = ""
    shadow_days: int = 14
    max_auto_actions_per_hour: int = 5
    approval_ttl_hours: int = 168
    max_quarantine_bytes: int = 2 * 1024**3
    # Files may only be quarantined from under these roots (after resolving symlinks)...
    quarantine_roots: list[str] = field(default_factory=lambda: [
        "/Users/", "/private/tmp/", "/private/var/tmp/", "/private/var/folders/"])
    # ...and never when the path contains one of these.
    quarantine_excludes: list[str] = field(default_factory=lambda: [
        "/Library/Keychains/", "/.ssh/", "/Library/Mail/", "/Library/Messages/",
        ".photoslibrary/", "/Library/Application Support/Bastion/", "/Library/Mobile Documents/",
    ])
    launch_dirs: list[str] = field(default_factory=lambda: [
        "/Library/LaunchAgents/", "/Library/LaunchDaemons/"])
    user_launch_dir_pattern: str = r"^/Users/[^/]+/Library/LaunchAgents/"
    # Names of programs that are never paused *when they run from a protected location*
    # below. The same name anywhere else is reported as a look-alike and gets no protection.
    protected_process_names: list[str] = field(default_factory=lambda: [
        "launchd", "kernel_task", "WindowServer", "loginwindow", "Finder", "Dock",
        "SystemUIServer", "santad", "Santa", "com.northpolesec.santa.daemon", "LuLu",
        "com.objective-see.lulu.extension", "BlockBlock", "BlockBlock Helper", "osqueryd",
        "bastiond", "sshd", "tailscaled", "Tailscale", "OrbStack", "OrbStack Helper",
    ])
    protected_path_prefixes: list[str] = field(default_factory=lambda: [
        "/System/", "/usr/libexec/", "/sbin/", "/usr/sbin/", "/opt/bastion/", "/opt/osquery/",
        "/Applications/Santa.app/", "/Applications/LuLu.app/",
        "/Applications/BlockBlock Helper.app/", "/Library/Objective-See/",
        "/Library/SystemExtensions/", "/Applications/Tailscale.app/",
        "/Applications/OrbStack.app/", "/Applications/BlockBlock.app/",
        "/opt/homebrew/Cellar/tailscale/", "/usr/local/Cellar/tailscale/",
    ])
    protected_label_prefixes: list[str] = field(default_factory=lambda: [
        "com.apple.", "com.bastion.", "io.osquery.", "com.northpolesec.",
        "com.objective-see.", "com.tailscale.", "io.tailscale.", "dev.orbstack.",
        "com.docker.",
    ])


@dataclass
class BaselineConfig:
    learning_days: int = 14
    # Paths containing any of these markers count as "built locally" and never raise
    # first-seen binary findings. Case-insensitive substring match.
    dev_path_markers: list[str] = field(
        default_factory=lambda: [
            "/git/",
            "/target/debug/",
            "/target/release/",
            "/.build/",
            "/build/",
            "/node_modules/",
            "/DerivedData/",
            "/PycharmProjects/",
            "/eclipse-workspace/",
        ]
    )


@dataclass
class Config:
    data_dir: Path = Path("/Library/Application Support/Bastion")
    rules_dir: Path | None = None
    retention_days: int = 14            # raw events (about 90 MB a day on a busy Mac)
    detection_retention_days: int = 90  # detections are small and worth keeping longer
    osquery: OsquerySource = field(default_factory=OsquerySource)
    santa: SantaSource = field(default_factory=SantaSource)
    unified_log: UnifiedLogSource = field(default_factory=UnifiedLogSource)
    notify: NotifyConfig = field(default_factory=NotifyConfig)
    baseline: BaselineConfig = field(default_factory=BaselineConfig)
    edge_api: EdgeApiConfig = field(default_factory=EdgeApiConfig)
    presence: PresenceConfig = field(default_factory=PresenceConfig)
    executor: ExecutorConfig = field(default_factory=ExecutorConfig)
    extra_redaction_patterns: list[str] = field(default_factory=list)
    detection_dedupe_seconds: int = 60

    @property
    def db_path(self) -> Path:
        return self.data_dir / "bastion.db"

    @property
    def executor_db_path(self) -> Path:
        return self.data_dir / "executor.db"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "quarantine"

    def resolved_rules_dir(self) -> Path:
        if self.rules_dir:
            return self.rules_dir
        return bundled_rules_dir()


def bundled_rules_dir() -> Path:
    """Rules shipped with the package (wheel) or, in a source checkout, the repo's rules/."""
    pkg_rules = Path(__file__).parent / "_rules"
    if pkg_rules.is_dir():
        return pkg_rules
    return Path(__file__).resolve().parents[2] / "rules"


def _merge(dc, values: dict):
    for key, value in values.items():
        if not hasattr(dc, key):
            raise ValueError(f"unknown config key: {key}")
        current = getattr(dc, key)
        if hasattr(current, "__dataclass_fields__") and isinstance(value, dict):
            _merge(current, value)
        elif isinstance(current, Path) or key in {"rules_dir", "data_dir"}:
            setattr(dc, key, Path(value) if value else None)
        else:
            setattr(dc, key, value)


def set_toml_value(text: str, section: str, key: str, literal: str) -> str:
    """Set `key = literal` inside `[section]` of TOML text, keeping everything else.

    Appends the key (or the whole section) if missing. `literal` is a TOML literal, e.g.
    `true`, `8765` or `"quoted"`. Only handles the flat sections Bastion's config uses.
    """
    lines = text.splitlines()
    header = f"[{section}]"
    try:
        start = next(i for i, ln in enumerate(lines) if ln.strip() == header)
    except StopIteration:
        return text.rstrip("\n") + f"\n\n{header}\n{key} = {literal}\n"
    end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")),
               len(lines))
    for i in range(start + 1, end):
        if lines[i].split("=", 1)[0].strip() == key and "=" in lines[i]:
            lines[i] = f"{key} = {literal}"
            break
    else:
        insert = end
        while insert > start + 1 and not lines[insert - 1].strip():
            insert -= 1
        lines.insert(insert, f"{key} = {literal}")
    return "\n".join(lines) + "\n"


class ConfigPermissionError(PermissionError):
    """The config file exists but this user can't read it (it's root-only by design)."""


def load_config(path: Path | str | None = None) -> Config:
    """Load config from `path`, $BASTION_CONFIG, or the default location."""
    cfg = Config()
    candidate = Path(path) if path else Path(os.environ.get(ENV_CONFIG, DEFAULT_CONFIG_PATH))
    try:
        exists = candidate.is_file()
        if exists:
            with candidate.open("rb") as fh:
                raw = tomllib.load(fh)
    except PermissionError as exc:
        raise ConfigPermissionError(f"can't read {candidate} (root-only)") from exc
    if exists:
        sources = raw.pop("sources", {})
        for name in ("osquery", "santa", "unified_log"):
            if name in sources:
                _merge(getattr(cfg, name), sources[name])
        _merge(cfg, raw)
    if cfg.data_dir is None:
        cfg.data_dir = Config().data_dir
    return cfg
