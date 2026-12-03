import sys; sys.dont_write_bytecode = True
"""
Krate Studio - Backend Daemon and IPC Engine.
Pure Python 3.9+ stdlib implementation.

Features:
- ThreadingHTTPServer with session-based auth and CSRF protection
- Bootstrap token exchange -> HttpOnly SameSite=Strict cookie + X-Krate-CSRF header
- Job supervisor with 10,000-line ring buffer per job, single-flight mutation mutex, SSE streaming
- Native pipe/env IPC: KRATE_BACKUP_PASSPHRASE env, stdin=PIPE for rotate and purge, 0700 SUDO_ASKPASS
- sg docker wrapper when docker socket permission is denied
- is_package detection and KRATE_HOME workspace hot-switching
- Ephemeral one-time password card extractor for identity users add / reset-password while scrubbing logs
- Structured read APIs: /api/v1/workspaces, /api/v1/status, /api/v1/doctor, /api/v1/config,
  /api/v1/credentials, /api/v1/lag (single-JVM batch), /api/v1/identity/users
- 5-stage Grafana/Perses SSO orchestrator (/api/v1/sso/orchestrate)
- Zero-CLI Remote SSH bootstrapper (/api/v1/remote/verify-host, /api/v1/remote/connect)
  with OpenSSH askpass helper (SSH_ASKPASS_REQUIRE=force, DISPLAY=krate:0) and TOFU verification
"""

import collections
import dataclasses
import hashlib
import http.cookies
import http.server
import hmac
import json
import os
import platform
import pwd
import queue
import re
import secrets
import shlex
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
import webbrowser
from pathlib import Path
from typing import Optional, Tuple, Dict, Any, List

# --- Constants & Defaults ---
DEFAULT_PORT = 8686
DEFAULT_HOST = "127.0.0.1"
RING_BUFFER_SIZE = 10000
SESSION_COOKIE_NAME = "krate_session"
CSRF_HEADER_NAME = "X-Krate-CSRF"
TOKEN_VALIDITY_SECONDS = 86400 * 7  # 7 days

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
DEFAULT_STATIC_DIR = os.path.join(SCRIPT_DIR, "static")

_SSO_DIR = os.path.join(REPO_ROOT, "sso")
if os.path.isdir(_SSO_DIR) and _SSO_DIR not in sys.path:
    sys.path.insert(0, _SSO_DIR)

try:
    import operations as _krate_ops  # type: ignore
except ImportError:
    _krate_ops = None

_ops_helper = _krate_ops

KAFKA_SECURITY_ALERTS = frozenset({
    "KafkaSecurityObserverDown", "KafkaListenerTlsProbeFailed",
    "KafkaListenerLegacyCa", "KafkaListenerCertificateExpiring",
    "KafkaAccessDenied", "KafkaInvalidScramCredentials",
})
KAFKA_CLIENT_STATUS_FIELDS = (
    "client_id", "secret_expires_at", "rotation_due_at", "seconds_until_expiry",
    "rotation_due", "pending", "previous_valid_until", "last_rotation_error",
)
KAFKA_STUDIO_CLIENT_DIR = ".krate-studio-clients"


def validate_kafka_client_id(value: Any) -> str:
    """Accept only a literal application ID; the CLI checks its full identity policy."""
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value)
            or value.startswith("krate-")):
        raise ValueError("Client ID must be 1-64 literal letters, digits, dots, underscores or hyphens without the reserved krate- prefix")
    return value


def _studio_client_home() -> Path:
    """Use the desktop user's account home, independent of request and workspace paths."""
    try:
        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        info = os.lstat(home)
    except (OSError, KeyError) as exc:
        raise ValueError("Studio user home is unavailable") from exc
    if not home.is_absolute() or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("Studio user home must be a same-user directory without a symlink")
    return home


def _canonical_studio_workspace_id(context: Any) -> str:
    """Bind a managed client to the captured installed workspace identity."""
    if (context.edition not in ("kraft", "epc") or not context.is_installed
            or not isinstance(context.effective_dir, str)
            or not os.path.isabs(context.effective_dir)
            or context.installation_id != f"{context.edition}:{context.effective_dir}"):
        raise ValueError("Select an installed KRaft or EPC workspace before managing Kafka clients")
    canonical_dir = os.path.realpath(context.effective_dir)
    if not os.path.isdir(canonical_dir):
        raise ValueError("Selected Kafka workspace is unavailable")
    return f"{context.edition}:{canonical_dir}"


def _require_private_studio_dir(path: Path, create: bool = False) -> None:
    """Create a directory if needed, then reject symlinks, foreign owners and weak modes."""
    if create:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("Studio managed client directory cannot be created") from exc
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ValueError("Studio managed client directory is unavailable") from exc
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("Studio managed client directory must be same-user, mode 0700 and not a symlink")


def managed_kafka_client_state_path(client_id: Any, context: Any, create: bool = False,
                                   check_dirs: bool = True) -> str:
    """Derive one confined state path; the request never supplies a filesystem path."""
    client_id = validate_kafka_client_id(client_id)
    workspace_id = _canonical_studio_workspace_id(context)
    home = _studio_client_home()
    workspace_key = hashlib.sha256(workspace_id.encode("utf-8")).hexdigest()
    client_key = hashlib.sha256(client_id.encode("ascii")).hexdigest()
    root = home / KAFKA_STUDIO_CLIENT_DIR
    workspace_dir = root / workspace_key
    client_dir = workspace_dir / client_key
    if check_dirs:
        for directory in (root, workspace_dir, client_dir):
            _require_private_studio_dir(directory, create=create)
    return str(client_dir / "state.json")


def _require_private_studio_file(path: str, description: str) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ValueError(f"{description} is unavailable") from exc
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError(f"{description} must be a same-user mode 0600 regular file without a symlink")


def _check_managed_client_lock(state_path: str) -> None:
    lock_path = state_path + ".lock"
    if os.path.lexists(lock_path):
        _require_private_studio_file(lock_path, "Studio managed client lock")


def validate_private_kafka_client_state(client_id: Any, context: Any) -> str:
    """Recheck the server-derived directories, state and lock before every CLI use."""
    state_path = managed_kafka_client_state_path(client_id, context)
    _require_private_studio_file(state_path, "Studio managed client state")
    _check_managed_client_lock(state_path)
    return state_path


def validate_new_kafka_client_state(client_id: Any, context: Any) -> str:
    """Prepare a private server-owned destination for one new client."""
    state_path = managed_kafka_client_state_path(client_id, context, create=True)
    if os.path.lexists(state_path):
        raise ValueError("Studio already has a state file for this client ID")
    _check_managed_client_lock(state_path)
    return state_path


def validate_kafka_client_register_params(params: Any, context: Any) -> dict:
    """Validate Studio form values before the CLI applies its authoritative policy."""
    if not isinstance(params, dict) or set(params) not in (
            {"client_id", "topic", "access"},
            {"client_id", "topic", "group", "access"}):
        raise ValueError("Registration needs client ID, topic, access and optional group")
    client_id = validate_kafka_client_id(params["client_id"])
    topic = params["topic"]
    group = params.get("group", "")
    access = params["access"]
    if (not isinstance(topic, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,249}", topic)
            or topic in (".", "..") or not isinstance(group, str)
            or (group and (not re.fullmatch(r"[A-Za-z0-9._-]{1,249}", group) or group in (".", "..")))):
        raise ValueError("Use literal client, topic and group names with letters, digits, dot, underscore or hyphen")
    if access not in ("read", "write", "read-write"):
        raise ValueError("Choose read, write or read-write access")
    if (access == "write" and group) or (access != "write" and not group):
        raise ValueError("Read access needs a group; write-only access must omit the group")
    validated = {"client_id": client_id, "state_path": validate_new_kafka_client_state(client_id, context),
                 "topic": topic, "access": access}
    if group:
        validated["group"] = group
    return validated


class WorkspaceSwitchConflictError(RuntimeError):
    """Raised when a workspace switch is attempted while a mutation operation is active."""


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def is_lock_dir_active(lock_dir: str) -> bool:
    """Checks whether a Krate atomic directory lock (.operation.lock or .identity.lock) is held by a live process."""
    if not lock_dir or not os.path.isdir(lock_dir):
        return False
    pid_file = os.path.join(lock_dir, "pid")
    try:
        if os.path.isfile(pid_file):
            with open(pid_file, "r", encoding="utf-8", errors="replace") as f:
                raw_pid = f.read().strip()
            if raw_pid.isdigit():
                return _is_pid_alive(int(raw_pid))
        mtime = os.path.getmtime(lock_dir)
        return (time.time() - mtime) < 60.0
    except OSError:
        return False


@dataclasses.dataclass(frozen=True)
class OperationContext:
    """Immutable resolved workspace and installation context captured per operation."""

    schema_version: int = 1
    source_dir: str = ""
    install_dir: str = ""
    effective_dir: Optional[str] = None
    installation_id: str = ""
    edition: str = "kraft"
    runtime_kind: str = "checkout"
    is_package: bool = False
    is_installed: bool = True
    env_path: Optional[str] = None
    monitoring_env_path: Optional[str] = None
    config_revision: Optional[str] = None
    has_draft: bool = False
    pending_services: Tuple[Any, ...] = ()
    recovery_required: bool = False
    recovery_summary: Optional[dict] = None
    cluster_project: str = "krate-kraft"
    monitoring_project: str = "krate-kraft-monitoring"
    explicit_krate_home: Optional[str] = None

    def __init__(
        self,
        schema_version: int = 1,
        source_dir: str = "",
        install_dir: str = "",
        effective_dir: Optional[str] = None,
        installation_id: str = "",
        edition: str = "kraft",
        runtime_kind: str = "checkout",
        is_package: bool = False,
        is_installed: bool = True,
        env_path: Optional[str] = None,
        monitoring_env_path: Optional[str] = None,
        config_revision: Optional[str] = None,
        has_draft: bool = False,
        pending_services: Tuple[Any, ...] = (),
        recovery_required: bool = False,
        recovery_summary: Optional[dict] = None,
        cluster_project: str = "krate-kraft",
        monitoring_project: str = "krate-kraft-monitoring",
        explicit_krate_home: Optional[str] = None,
    ) -> None:
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(self, "source_dir", source_dir)
        object.__setattr__(self, "install_dir", install_dir)
        object.__setattr__(self, "effective_dir", effective_dir)
        object.__setattr__(self, "installation_id", installation_id)
        object.__setattr__(self, "edition", edition)
        object.__setattr__(self, "runtime_kind", runtime_kind)
        object.__setattr__(self, "is_package", is_package)
        object.__setattr__(self, "is_installed", is_installed)
        object.__setattr__(self, "env_path", env_path)
        object.__setattr__(self, "monitoring_env_path", monitoring_env_path)
        object.__setattr__(self, "config_revision", config_revision)
        object.__setattr__(self, "has_draft", has_draft)
        object.__setattr__(self, "pending_services", pending_services)
        object.__setattr__(self, "recovery_required", recovery_required)
        object.__setattr__(self, "recovery_summary", recovery_summary)
        object.__setattr__(self, "cluster_project", cluster_project)
        object.__setattr__(self, "monitoring_project", monitoring_project)
        object.__setattr__(self, "explicit_krate_home", explicit_krate_home)

    @property
    def working_dir(self) -> str:
        return self.effective_dir or self.source_dir

    @property
    def krate_bin(self) -> str:
        return os.path.join(self.working_dir, "krate")

    def cli_for_action(self, action: str) -> Tuple[str, str]:
        if self.is_package and action in ("install", "load-images", "docker-install", "clear-images", "clear_images"):
            return os.path.join(self.source_dir, "krate"), self.source_dir
        return self.krate_bin, self.working_dir

    def subprocess_env(self, extra_env: Optional[dict] = None) -> Dict[str, str]:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if self.explicit_krate_home:
            env["KRATE_HOME"] = self.explicit_krate_home
        elif self.runtime_kind in ("package_uninstalled", "installed") and self.install_dir:
            env["KRATE_HOME"] = self.install_dir
        if extra_env:
            env.update(extra_env)
        return env

    @classmethod
    def from_dict(cls, data: Dict[str, Any], explicit_krate_home: Optional[str] = None) -> "OperationContext":
        projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
        edition = str(data.get("edition") or data.get("variant") or "kraft")
        source_dir = str(data.get("source_dir") or data.get("path") or "")
        install_dir = str(data.get("install_dir") or data.get("krate_home") or f"/opt/krate/{edition}")
        effective_dir = data.get("effective_dir")
        if effective_dir is not None:
            effective_dir = str(effective_dir)
        pending = data.get("pending_services")
        pending_tuple = tuple(pending) if isinstance(pending, (list, tuple)) else ()
        return cls(
            schema_version=int(data.get("schema_version", 1)),
            source_dir=source_dir,
            install_dir=install_dir,
            effective_dir=effective_dir,
            installation_id=str(data.get("installation_id") or f"{edition}:{effective_dir or source_dir}"),
            edition=edition,
            runtime_kind=str(data.get("runtime_kind") or "checkout"),
            is_package=bool(data.get("is_package", False)),
            is_installed=bool(data.get("is_installed", True)),
            env_path=str(data["env_path"]) if data.get("env_path") else None,
            monitoring_env_path=str(data["monitoring_env_path"]) if data.get("monitoring_env_path") else None,
            config_revision=str(data["config_revision"]) if data.get("config_revision") else None,
            has_draft=bool(data.get("has_draft", False)),
            pending_services=pending_tuple,
            recovery_required=bool(data.get("recovery_required", False)),
            recovery_summary=dict(data["recovery_summary"]) if isinstance(data.get("recovery_summary"), dict) else None,
            cluster_project=str(projects.get("cluster") or f"krate-{edition}"),
            monitoring_project=str(projects.get("monitoring") or f"krate-{edition}-monitoring"),
            explicit_krate_home=explicit_krate_home,
        )

    def to_dict(self, active: bool = True) -> Dict[str, Any]:
        target_dir = self.working_dir
        krate_bin = os.path.join(target_dir, "krate")
        has_krate = os.path.isfile(krate_bin) and os.access(krate_bin, os.X_OK)
        if not has_krate and self.source_dir:
            src_bin = os.path.join(self.source_dir, "krate")
            has_krate = os.path.isfile(src_bin) and os.access(src_bin, os.X_OK)
        compose_file = os.path.join(target_dir, "docker-compose.yml")
        has_compose = os.path.isfile(compose_file) or os.path.isfile(os.path.join(self.source_dir, "docker-compose.yml"))
        env_exists = bool(self.env_path and os.path.isfile(self.env_path))
        return {
            "schema_version": self.schema_version,
            "path": target_dir,
            "source_dir": self.source_dir,
            "install_dir": self.install_dir,
            "effective_dir": self.effective_dir,
            "installation_id": self.installation_id,
            "edition": self.edition,
            "variant": self.edition,
            "runtime_kind": self.runtime_kind,
            "name": os.path.basename(target_dir) or target_dir,
            "has_krate": has_krate,
            "is_package": self.is_package,
            "is_installed": self.is_installed,
            "krate_home": self.install_dir,
            "is_repo": self.runtime_kind == "checkout",
            "has_compose": has_compose,
            "env_exists": env_exists,
            "env_path": self.env_path,
            "monitoring_env_path": self.monitoring_env_path,
            "config_revision": self.config_revision,
            "has_draft": self.has_draft,
            "pending_services": list(self.pending_services),
            "recovery_required": self.recovery_required,
            "recovery_summary": self.recovery_summary,
            "projects": {
                "cluster": self.cluster_project,
                "monitoring": self.monitoring_project,
            },
            "active": active,
        }


# --- Session & Security Store ---
class SessionStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._sessions = {}  # session_id -> {csrf_token, created_at, expires_at}

    def create_session(self) -> Tuple[str, str]:
        with self._lock:
            session_id = secrets.token_hex(32)
            csrf_token = secrets.token_hex(32)
            now = time.time()
            self._sessions[session_id] = {
                "csrf_token": csrf_token,
                "created_at": now,
                "expires_at": now + TOKEN_VALIDITY_SECONDS,
            }
            pair = (session_id, csrf_token)
        return pair

    def validate_session(self, session_id: str) -> bool:
        if not session_id:
            return False
        valid = False
        with self._lock:
            info = self._sessions.get(session_id)
            if info:
                if time.time() > info["expires_at"]:
                    del self._sessions[session_id]
                else:
                    valid = True
        return valid

    def get_csrf_token(self, session_id: str) -> Optional[str]:
        if not session_id:
            return None
        token = None
        with self._lock:
            info = self._sessions.get(session_id)
            if info and time.time() <= info["expires_at"]:
                token = info["csrf_token"]
        return token

    def validate_csrf(self, session_id: str, csrf_token: str) -> bool:
        if not session_id or not csrf_token:
            return False
        stored_csrf = self.get_csrf_token(session_id)
        if not stored_csrf:
            return False
        return hmac.compare_digest(stored_csrf, csrf_token)

    def revoke_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)


# --- Workspace Manager ---
class WorkspaceManager:
    def __init__(
        self,
        initial_path: Optional[str] = None,
        job_supervisor: Optional["JobSupervisor"] = None,
    ):
        self._lock = threading.RLock()
        self.job_supervisor: Optional["JobSupervisor"] = job_supervisor
        self._selected_source_dir = self._resolve_workspace(initial_path)
        self._active_context: OperationContext = self._resolve_context_for_path(self._selected_source_dir)
        self.active_workspace = self._active_context.working_dir

    @staticmethod
    def _resolve_workspace(path: Optional[str]) -> str:
        if path and os.path.isdir(path):
            return os.path.abspath(path)

        # Environment override
        env_home = os.environ.get("KRATE_HOME")
        if env_home and os.path.isdir(env_home):
            return os.path.abspath(env_home)

        # Prefer caller's working directory if it contains a krate CLI
        cwd = os.getcwd()
        if os.path.isfile(os.path.join(cwd, "krate")):
            return os.path.abspath(cwd)

        # Check package/installed root if krate sits directly beside ui/
        if os.path.isfile(os.path.join(REPO_ROOT, "krate")):
            return os.path.abspath(REPO_ROOT)

        # Check default paths: kraft edition under repo root
        kraft_dir = os.path.join(REPO_ROOT, "kraft")
        if os.path.isdir(kraft_dir) and os.path.exists(os.path.join(kraft_dir, "krate")):
            return kraft_dir

        # Check epc edition under repo root
        epc_dir = os.path.join(REPO_ROOT, "epc")
        if os.path.isdir(epc_dir) and os.path.exists(os.path.join(epc_dir, "krate")):
            return epc_dir

        # Standard install locations
        for std in ["/opt/krate/kraft", "/opt/krate/epc"]:
            if os.path.isdir(std):
                return std

        return os.path.abspath(cwd)

    @staticmethod
    def _resolve_context_for_path(
        ws_path: str,
        explicit_krate_home: Optional[str] = None,
    ) -> OperationContext:
        target = os.path.abspath(ws_path)
        krate_bin = os.path.join(target, "krate")
        env_copy = os.environ.copy()
        env_copy["PYTHONDONTWRITEBYTECODE"] = "1"
        if explicit_krate_home:
            env_copy["KRATE_HOME"] = explicit_krate_home

        if os.path.isfile(krate_bin) and os.access(krate_bin, os.X_OK):
            try:
                res = subprocess.run(
                    [krate_bin, "workspace", "resolve", "--json"],
                    cwd=target,
                    env=env_copy,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if res.returncode == 0 and res.stdout.strip():
                    payload = json.loads(res.stdout)
                    if isinstance(payload, dict):
                        return OperationContext.from_dict(payload, explicit_krate_home=explicit_krate_home)
            except Exception:
                pass

        if _krate_ops is not None:
            try:
                payload = _krate_ops.resolve_workspace(
                    source_dir=target,
                    install_dir=explicit_krate_home or os.environ.get("KRATE_HOME"),
                )
                return OperationContext.from_dict(payload, explicit_krate_home=explicit_krate_home)
            except Exception:
                pass

        # Minimal fallback if neither CLI nor helper module could be invoked
        variant = "epc" if os.path.basename(target) == "epc" else "kraft"
        krate_home = os.path.abspath(explicit_krate_home or os.environ.get("KRATE_HOME") or f"/opt/krate/{variant}")
        has_images = os.path.isdir(os.path.join(target, "images"))
        has_makefile = os.path.isfile(os.path.join(target, "..", "Makefile")) and os.path.isfile(
            os.path.join(target, "..", "kafbat-ui", "build.py")
        )
        is_pkg = has_images and not has_makefile and (os.path.realpath(target) != os.path.realpath(krate_home))
        if has_makefile:
            rt_kind = "checkout"
            eff_dir: Optional[str] = target
            is_inst = True
        elif is_pkg:
            inst_cli = os.path.join(krate_home, "krate")
            if os.path.isfile(inst_cli) and os.access(inst_cli, os.X_OK):
                rt_kind = "installed"
                eff_dir = krate_home
                is_inst = True
            else:
                rt_kind = "package_uninstalled"
                eff_dir = None
                is_inst = False
        else:
            rt_kind = "installed"
            krate_home = target
            eff_dir = target
            is_inst = True
        return OperationContext(
            schema_version=1,
            source_dir=target,
            install_dir=krate_home,
            effective_dir=eff_dir,
            installation_id=f"{variant}:{eff_dir or target}",
            edition=variant,
            runtime_kind=rt_kind,
            is_package=is_pkg,
            is_installed=is_inst,
            env_path=os.path.join(eff_dir, ".env") if eff_dir else None,
            monitoring_env_path=os.path.join(eff_dir, "monitoring", ".env") if eff_dir else None,
            config_revision=None,
            cluster_project=f"krate-{variant}",
            monitoring_project=f"krate-{variant}-monitoring",
            explicit_krate_home=explicit_krate_home,
        )

    def get_context(self, ws_path: Optional[str] = None) -> OperationContext:
        if ws_path:
            return self._resolve_context_for_path(os.path.abspath(ws_path))
        with self._lock:
            ctx = self._resolve_context_for_path(
                self._selected_source_dir,
                explicit_krate_home=self._active_context.explicit_krate_home,
            )
            self._active_context = ctx
            self.active_workspace = ctx.working_dir
        return ctx

    def get_info(self, ws_path: Optional[str] = None) -> dict:
        if ws_path:
            abs_target = os.path.abspath(ws_path)
            ctx = self._resolve_context_for_path(abs_target)
            with self._lock:
                is_active = abs_target in (
                    self.active_workspace,
                    self._selected_source_dir,
                    self._active_context.source_dir,
                    self._active_context.effective_dir,
                )
            info = ctx.to_dict(active=is_active)
            info["path"] = ctx.working_dir if is_active else abs_target
            return info
        ctx = self.get_context()
        return ctx.to_dict(active=True)

    def has_active_mutation(self) -> Tuple[bool, Optional[str]]:
        if self.job_supervisor is not None:
            active_job_id = self.job_supervisor.get_active_mutation_job_id()
            if active_job_id:
                return True, active_job_id
        with self._lock:
            ctx = self._active_context
        for base in (ctx.effective_dir, ctx.source_dir, ctx.install_dir):
            if not base:
                continue
            for lock_name in (".operation.lock", ".identity.lock"):
                lock_dir = os.path.join(base, "auth", lock_name)
                if is_lock_dir_active(lock_dir):
                    return True, lock_name
        return False, None

    def rebind_after_install(self, context: Optional[OperationContext] = None) -> OperationContext:
        with self._lock:
            source_target = context.source_dir if (context and context.source_dir) else self._selected_source_dir
            explicit_home = context.install_dir if (context and context.install_dir) else None
            new_ctx = self._resolve_context_for_path(source_target, explicit_krate_home=explicit_home)
            self._active_context = new_ctx
            if new_ctx.effective_dir:
                self.active_workspace = new_ctx.effective_dir
                self._selected_source_dir = new_ctx.effective_dir
            else:
                self.active_workspace = new_ctx.working_dir
        return new_ctx

    def list_workspaces(self) -> List[dict]:
        candidates = set()
        with self._lock:
            candidates.add(self.active_workspace)
            candidates.add(self._selected_source_dir)

        if os.path.isfile(os.path.join(REPO_ROOT, "krate")):
            candidates.add(os.path.abspath(REPO_ROOT))

        # Check repository editions
        for ed in ["kraft", "epc"]:
            d = os.path.join(REPO_ROOT, ed)
            if os.path.isdir(d):
                candidates.add(os.path.abspath(d))

        # Check /opt/krate/*
        for opt in ["/opt/krate/kraft", "/opt/krate/epc"]:
            if os.path.isdir(opt):
                candidates.add(os.path.abspath(opt))

        # Check current dir if it is a workspace
        cwd = os.path.abspath(os.getcwd())
        if os.path.isfile(os.path.join(cwd, "krate")) or os.path.isfile(
            os.path.join(cwd, "docker-compose.yml")
        ):
            candidates.add(cwd)

        results = []
        seen_paths = set()
        for c in sorted(candidates):
            if os.path.isdir(c):
                info = self.get_info(c)
                if info["has_krate"] or info["has_compose"] or c == self.active_workspace:
                    if info["path"] not in seen_paths:
                        seen_paths.add(info["path"])
                        results.append(info)
        return results

    def switch_workspace(self, path: str) -> dict:
        candidate = path.strip()
        abs_path = os.path.abspath(candidate)
        if not os.path.isdir(abs_path) and candidate in ("kraft", "epc"):
            repo_ed = os.path.join(REPO_ROOT, candidate)
            opt_ed = f"/opt/krate/{candidate}"
            if os.path.isdir(repo_ed):
                abs_path = os.path.abspath(repo_ed)
            elif os.path.isdir(opt_ed):
                abs_path = os.path.abspath(opt_ed)
        if not os.path.isdir(abs_path):
            raise ValueError(f"Directory does not exist: {path}")
        with self._lock:
            active_mut, active_id = self.has_active_mutation()
            if active_mut:
                raise WorkspaceSwitchConflictError(
                    f"Cannot switch workspace while a mutation operation is active ({active_id})"
                )
            self._selected_source_dir = abs_path
            ctx = self._resolve_context_for_path(abs_path)
            self._active_context = ctx
            self.active_workspace = ctx.working_dir
            ws_info = ctx.to_dict(active=True)
        return ws_info


# --- Docker & System IPC Helpers ---
def check_docker_socket_permission() -> Tuple[bool, bool]:
    """
    Returns (direct_access_ok, sg_docker_needed).
    """
    try:
        res = subprocess.run(
            ["docker", "info"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            return True, False
        if "permission denied" in res.stderr.lower():
            try:
                sg_res = subprocess.run(
                    ["sg", "docker", "-c", "docker info"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                if sg_res.returncode == 0:
                    return False, True
            except Exception:
                pass
    except Exception:
        pass
    return False, False


def check_sudo_challenge_needed(
    action: str,
    params: dict,
    ws_info: dict,
    sudo_password: Optional[str],
) -> Tuple[bool, str]:
    """
    Determines whether the requested action requires root privileges and a sudo password prompt.
    Returns (needs_sudo, message).
    """
    if sudo_password:
        return False, ""
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return False, ""

    requires_root = False
    reason = f"Operation '{action}' requires root privileges on the host system (via sudo -A)."

    fix_id = params.get("fix") if isinstance(params, dict) else None
    if action in ("docker-install", "start-docker") or (
        action == "doctor_fix" and fix_id in ("docker-install", "start-docker")
    ):
        requires_root = True
        reason = "Installing or starting Docker requires host root privileges (via sudo -A)."
    elif action == "install" or (action == "doctor_fix" and fix_id == "install"):
        krate_home = ws_info.get("krate_home") or f"/opt/krate/{ws_info.get('variant', 'kraft')}"
        parent_dir = os.path.dirname(krate_home)
        home_writable = (os.path.isdir(krate_home) and os.access(krate_home, os.W_OK)) or (
            not os.path.exists(krate_home)
            and os.path.isdir(parent_dir)
            and os.access(parent_dir, os.W_OK)
        )
        epc_data_unwritable = ws_info.get("variant") == "epc" and not (
            os.path.isdir("/data") and os.access("/data", os.W_OK)
        )
        if ws_info.get("is_package") or not home_writable or epc_data_unwritable:
            requires_root = True
            reason = f"Installing into {krate_home} requires root privileges (via sudo -A)."
    elif action == "identity_logrotate" and isinstance(params, dict) and params.get("install"):
        requires_root = True
        reason = "Installing logrotate configuration into /etc/logrotate.d requires root privileges."

    if not requires_root:
        return False, ""

    # Check if passwordless sudo is already cached or configured
    try:
        res = subprocess.run(
            ["sudo", "-n", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
        )
        if res.returncode == 0:
            return False, ""
    except Exception:
        pass

    return True, reason


class SudoAskpassContext:
    """Creates a temporary executable helper script (0700) and sudo -A wrapper for SUDO_ASKPASS."""

    def __init__(self, password: Optional[str]):
        self.enabled = bool(password)
        self.helper_path = None
        self.temp_dir = None

    def __enter__(self):
        if not self.enabled:
            return None
        self.temp_dir = tempfile.mkdtemp(prefix="krate_sudo_")
        os.chmod(self.temp_dir, 0o700)

        self.helper_path = os.path.join(self.temp_dir, "krate_askpass.sh")
        with open(self.helper_path, "w", encoding="utf-8") as f:
            f.write('#!/bin/sh\n# askpass pw helper\nprintf "%s\\n" "$KRATE_ASKPASS_SECRET"\n')
        os.chmod(self.helper_path, 0o700)

        real_sudo = shutil.which("sudo") or "/usr/bin/sudo"
        sudo_wrapper = os.path.join(self.temp_dir, "sudo")
        with open(sudo_wrapper, "w", encoding="utf-8") as f:
            f.write(f'#!/bin/sh\nexec "{real_sudo}" -A "$@"\n')
        os.chmod(sudo_wrapper, 0o700)
        return self.helper_path

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.temp_dir and os.path.exists(self.temp_dir):
            try:
                shutil.rmtree(self.temp_dir, ignore_errors=True)
            except OSError:
                pass
        elif self.helper_path and os.path.exists(self.helper_path):
            try:
                os.remove(self.helper_path)
            except OSError:
                pass


# --- Job Supervisor with Ring Buffer & Secret Extractor ---
class Job:
    def __init__(
        self,
        job_id: str,
        action: str,
        is_mutation: bool = True,
        context: Optional[OperationContext] = None,
    ):
        self.id = job_id
        self.action = action
        self.is_mutation = is_mutation
        self.context: Optional[OperationContext] = context
        self.status = "running"  # running, succeeded, failed, cancelled
        self.exit_code = None
        self.started_at = time.time()
        self.ended_at = None
        self.logs = collections.deque(maxlen=RING_BUFFER_SIZE)
        self.ephemeral = {}  # Extracted one-time passwords or credentials
        self.result: Optional[dict] = None  # Parsed structured JSON command result when available
        self._seq = 0
        self._lock = threading.Lock()
        self._subscribers = []  # List of queue.Queue
        self._done_event = threading.Event()
        self.process: Optional[subprocess.Popen] = None

    def add_log(self, stream: str, text: str) -> None:
        with self._lock:
            self._seq += 1
            entry = {
                "seq": self._seq,
                "stream": stream,
                "text": text,
                "timestamp": time.time(),
            }
            self.logs.append(entry)
            dead_subs = []
            for q in self._subscribers:
                try:
                    q.put_nowait(entry)
                except queue.Full:
                    dead_subs.append(q)
            for d in dead_subs:
                self._subscribers.remove(d)

    def subscribe(self) -> queue.Queue:
        q = queue.Queue(maxsize=1000)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def finish(self, exit_code: int) -> None:
        with self._lock:
            self.exit_code = exit_code
            self.status = "succeeded" if exit_code == 0 else "failed"
            self.ended_at = time.time()
            self._done_event.set()

    def cancel(self) -> bool:
        if self.process and self.status == "running":
            try:
                self.process.terminate()
                self.status = "cancelled"
                self.ended_at = time.time()
                self._done_event.set()
                return True
            except Exception:
                pass
        return False

    def get_logs_since(self, last_seq: int) -> List[dict]:
        with self._lock:
            entries = [e for e in self.logs if e["seq"] > last_seq]
        return entries

    def consume_ephemeral(self) -> dict:
        with self._lock:
            if not self.ephemeral:
                data = {}
            else:
                data = dict(self.ephemeral)
                self.ephemeral.clear()
        return data

    def to_dict(self, consume_ephemeral: bool = False) -> dict:
        return {
            "id": self.id,
            "action": self.action,
            "status": self.status,
            "exit_code": self.exit_code,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "is_mutation": self.is_mutation,
            "context": self.context.to_dict() if self.context else None,
            "ephemeral": self.consume_ephemeral() if consume_ephemeral else {},
            "result": self.result,
            "log_lines_count": len(self.logs),
        }


class JobSupervisor:
    def __init__(self, workspace_mgr: Optional[WorkspaceManager] = None):
        self._mutation_lock = threading.Lock()
        self._active_mutation_job_id: Optional[str] = None
        self._jobs_lock = threading.Lock()
        self._jobs: Dict[str, Job] = {}
        self.workspace_mgr: Optional[WorkspaceManager] = workspace_mgr
        if workspace_mgr is not None:
            workspace_mgr.job_supervisor = self

    def get_active_mutation_job_id(self) -> Optional[str]:
        with self._jobs_lock:
            active_id = self._active_mutation_job_id
            if active_id:
                job = self._jobs.get(active_id)
                if job and job.status == "running":
                    return active_id
            for j in self._jobs.values():
                if j.is_mutation and j.status == "running":
                    return j.id
        if self._mutation_lock.locked():
            return active_id or "active"
        return None

    def register_custom_job(self, job: Job, is_mutation: bool = False) -> None:
        if is_mutation:
            acquired = self._mutation_lock.acquire(blocking=False)
            if not acquired:
                with self._jobs_lock:
                    active_id = self._active_mutation_job_id
                raise RuntimeError(f"Another mutation job is currently in progress: {active_id}")
            with self._jobs_lock:
                self._active_mutation_job_id = job.id
        with self._jobs_lock:
            self._jobs[job.id] = job

    def release_mutation_job(self, job_id: str) -> None:
        with self._jobs_lock:
            if self._active_mutation_job_id == job_id:
                self._active_mutation_job_id = None
        try:
            self._mutation_lock.release()
        except RuntimeError:
            pass

    def acquire_sync_mutation(self, label: str = "config") -> Tuple[bool, str]:
        ws_lock = getattr(self.workspace_mgr, "_lock", None) if self.workspace_mgr is not None else None
        if ws_lock is not None:
            ws_lock.acquire()
        try:
            if self.workspace_mgr is not None:
                has_mut, lock_holder = self.workspace_mgr.has_active_mutation()
                if has_mut:
                    return False, (lock_holder or "active")
            acquired = self._mutation_lock.acquire(blocking=False)
            if not acquired:
                holder = self.get_active_mutation_job_id() or "active"
                return False, holder
            slot_id = f"sync-{label}-{uuid.uuid4().hex[:8]}"
            with self._jobs_lock:
                self._active_mutation_job_id = slot_id
            return True, slot_id
        finally:
            if ws_lock is not None:
                ws_lock.release()

    def get_job(self, job_id: str) -> Optional[Job]:
        with self._jobs_lock:
            found = self._jobs.get(job_id)
        return found

    def list_jobs(self, limit: int = 50) -> List[dict]:
        with self._jobs_lock:
            jobs_list = sorted(self._jobs.values(), key=lambda j: j.started_at, reverse=True)
            serialized = [j.to_dict() for j in jobs_list[:limit]]
        return serialized

    def start_job(
        self,
        action: str,
        cmd,
        cwd: str,
        env_vars: Optional[dict] = None,
        stdin_data: Optional[str] = None,
        sudo_password: Optional[str] = None,
        is_mutation: bool = True,
        use_sg_docker: bool = False,
        context: Optional[OperationContext] = None,
    ) -> Job:
        job_id = str(uuid.uuid4())
        ws_lock = getattr(self.workspace_mgr, "_lock", None) if self.workspace_mgr is not None else None
        if ws_lock is not None:
            ws_lock.acquire()
        try:
            if is_mutation:
                if self.workspace_mgr is not None:
                    has_mut, lock_holder = self.workspace_mgr.has_active_mutation()
                    if has_mut:
                        raise RuntimeError(f"Another mutation operation is active ({lock_holder}). Wait for it to finish.")
                acquired = self._mutation_lock.acquire(blocking=False)
                if not acquired:
                    with self._jobs_lock:
                        active_id = self._active_mutation_job_id
                    raise RuntimeError(f"Another mutation job is currently in progress: {active_id}")
                with self._jobs_lock:
                    self._active_mutation_job_id = job_id

            if context is None and self.workspace_mgr is not None:
                context = self.workspace_mgr.get_context(cwd if cwd and os.path.isdir(cwd) else None)
            job = Job(job_id, action, is_mutation=is_mutation, context=context)

            with self._jobs_lock:
                self._jobs[job_id] = job
        finally:
            if ws_lock is not None:
                ws_lock.release()

        bound_cwd = cwd or (context.working_dir if context else os.getcwd())
        thread = threading.Thread(
            target=self._run_job_process,
            args=(job, cmd, bound_cwd, env_vars, stdin_data, sudo_password, is_mutation, use_sg_docker),
            daemon=True,
        )
        thread.start()
        return job

    def _run_job_process(
        self,
        job: Job,
        cmd,
        cwd: str,
        env_vars: Optional[dict],
        stdin_data: Optional[str],
        sudo_password: Optional[str],
        is_mutation: bool,
        use_sg_docker: bool,
    ) -> None:
        lock_released = False
        try:
            if job.context is not None:
                full_env = job.context.subprocess_env(env_vars)
            else:
                full_env = os.environ.copy()
                if env_vars:
                    full_env.update(env_vars)
                full_env["PYTHONDONTWRITEBYTECODE"] = "1"

            with SudoAskpassContext(sudo_password) as askpass_path:
                if askpass_path:
                    full_env["SUDO_ASKPASS"] = askpass_path
                    full_env["SUDO_ASKPASS_REQUIRE"] = "force"
                    full_env["DISPLAY"] = "krate:0"
                    full_env["KRATE_ASKPASS_SECRET"] = sudo_password or ""
                    askpass_dir = os.path.dirname(askpass_path)
                    full_env["PATH"] = f"{askpass_dir}{os.pathsep}{full_env.get('PATH', '')}"

                # Check if command needs sg docker wrapper or Windows WSL/bash runner
                exec_cmd = cmd
                if os.name == "nt" and isinstance(exec_cmd, list) and exec_cmd:
                    first_arg = str(exec_cmd[0])
                    if first_arg.endswith("krate") or first_arg.endswith(".sh"):
                        if shutil.which("wsl.exe"):
                            exec_cmd = [
                                "wsl.exe",
                                "bash",
                                "-c",
                                'script_path=$(wslpath -u "$1" 2>/dev/null || printf "%s" "$1"); shift; exec "$script_path" "$@"',
                                "bash",
                            ] + [str(c) for c in exec_cmd]
                        elif shutil.which("bash"):
                            exec_cmd = ["bash"] + [str(c) for c in exec_cmd]
                if use_sg_docker:
                    if isinstance(exec_cmd, list):
                        cmd_str = shlex.join([str(c) for c in exec_cmd])
                    else:
                        cmd_str = exec_cmd
                    exec_cmd = ["sg", "docker", "-c", cmd_str]

                shell_mode = isinstance(exec_cmd, str)

                job.add_log(
                    "stdout",
                    f"==> Starting {job.action} in {cwd} (PID {os.getpid()})...",
                )

                proc = subprocess.Popen(
                    exec_cmd,
                    cwd=cwd,
                    env=full_env,
                    stdin=subprocess.PIPE if stdin_data is not None else None,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    shell=shell_mode,
                    text=True,
                    bufsize=1,
                )
                job.process = proc

                if stdin_data is not None and proc.stdin is not None:
                    try:
                        proc.stdin.write(stdin_data)
                        proc.stdin.flush()
                        proc.stdin.close()
                    except Exception as e:
                        job.add_log("stderr", f"[stdin error: {e}]")

                # State machine for ephemeral one-time password extraction & log scrubbing
                password_prompt_pending = False
                pending_user = None
                stdout_raw_lines: List[str] = []

                def stream_reader(pipe, stream_name):
                    nonlocal password_prompt_pending, pending_user
                    for raw_line in iter(pipe.readline, ""):
                        line = raw_line.rstrip("\r\n")

                        # Check for ephemeral temporary password prompt
                        m_prompt = re.search(
                            r"Temporary password for ([A-Za-z0-9._-]+).*?shown once",
                            line,
                            re.IGNORECASE,
                        )
                        if m_prompt:
                            password_prompt_pending = True
                            pending_user = m_prompt.group(1)
                            job.add_log(stream_name, line)
                            continue

                        if password_prompt_pending:
                            clean_line = line.strip()
                            if clean_line:
                                # Extracted password
                                extracted_password = clean_line
                                job.ephemeral["one_time_password"] = extracted_password
                                job.ephemeral["user"] = pending_user or "unknown"
                                password_prompt_pending = False
                                pending_user = None

                                # Scrub from persisted & SSE logs!
                                scrubbed_line = (
                                    "  ******** [SCRUBBED - available in UI one-time reveal card]"
                                )
                                job.add_log(stream_name, scrubbed_line)
                                continue

                        # Also scrub credential lines printed by krate credentials / krate ui
                        m_cred = re.match(r"^(\s*Password:?\s+)(\S+.*)$", line, re.IGNORECASE)
                        if m_cred:
                            job.add_log(
                                stream_name,
                                f"{m_cred.group(1)}******** [SCRUBBED]",
                            )
                            continue

                        if stream_name == "stdout":
                            stdout_raw_lines.append(line)
                        job.add_log(stream_name, line)
                    pipe.close()

                t_out = threading.Thread(target=stream_reader, args=(proc.stdout, "stdout"), daemon=True)
                t_err = threading.Thread(target=stream_reader, args=(proc.stderr, "stderr"), daemon=True)
                t_out.start()
                t_err.start()

                t_out.join()
                t_err.join()
                rc = proc.wait()

                if stdout_raw_lines:
                    joined_stdout = "\n".join(stdout_raw_lines).strip()
                    if joined_stdout.startswith("{") and joined_stdout.endswith("}"):
                        try:
                            parsed_stdout = json.loads(joined_stdout)
                            if isinstance(parsed_stdout, dict):
                                job.result = parsed_stdout
                        except Exception:
                            pass

                if rc == 0 and self.workspace_mgr is not None and (
                    job.action == "install"
                    or (job.action == "doctor_fix" and isinstance(cmd, list) and "install" in cmd)
                ):
                    try:
                        rebound = self.workspace_mgr.rebind_after_install(job.context)
                        job.add_log(
                            "stdout",
                            f"==> Workspace bound to effective installation: {rebound.effective_dir or rebound.install_dir}",
                        )
                    except Exception:
                        pass

                job.add_log("stdout", f"==> Command exited with status {rc}")
                if is_mutation:
                    self.release_mutation_job(job.id)
                    lock_released = True
                job.finish(rc)

        except Exception as ex:
            job.add_log("stderr", f"[Execution error: {ex}]")
            if is_mutation and not lock_released:
                self.release_mutation_job(job.id)
                lock_released = True
            job.finish(-1)
        finally:
            if is_mutation and not lock_released:
                self.release_mutation_job(job.id)


# --- Structured Data Collectors ---
def _derive_compose_service(container_name: str, label_service: str = "") -> str:
    """Maps a container name to its Docker Compose service name if the label is absent."""
    if label_service and label_service.strip():
        return label_service.strip()
    name = (container_name or "").strip()
    m_broker = re.match(r"^(?:krate|epc)-broker-(\d+)$", name)
    if m_broker:
        return f"kafka-{m_broker.group(1)}"
    if name in ("krate-kafbat", "epc-kafbat"):
        return "kafka-ui"
    if name in ("krate-proxy", "epc-proxy"):
        return "proxy"
    m_compose = re.match(r"^krate-(?:kraft|epc)(?:-monitoring)?-([a-zA-Z0-9_-]+)-\d+$", name)
    if m_compose:
        return m_compose.group(1)
    return name


def _build_portal_urls(env: dict, mon: dict) -> dict:
    """Computes configured portal URLs for Kafbat UI, Grafana, Perses, and Loki."""
    fqdn = env.get("KAFKA_UI_FQDN") or socket.getfqdn() or "localhost"
    https_port = env.get("KAFKA_UI_HTTPS_PORT", "443")
    port_suffix = "" if https_port == "443" else f":{https_port}"
    public_url = (env.get("KEYCLOAK_PUBLIC_URL") or "").strip().rstrip("/")
    parsed_pub = urllib.parse.urlparse(public_url) if public_url else None
    pub_authority = parsed_pub.netloc if (parsed_pub and parsed_pub.netloc) else ""
    pub_host = parsed_pub.hostname if (parsed_pub and parsed_pub.hostname) else ""
    if pub_host and ":" in pub_host and not pub_host.startswith("["):
        pub_host = f"[{pub_host}]"

    # Kafbat UI: served over HTTPS via Nginx proxy
    if env.get("KAFKA_UI_AUTH_CONFIG") == "runtime.yml" and public_url:
        base_pub = public_url[:-len("/identity")] if public_url.endswith("/identity") else public_url
        kafbat_url = f"{base_pub}/"
    else:
        kafbat_url = f"https://{fqdn}{port_suffix}/"

    # Grafana: /grafana/ behind TLS proxy in realm.ini mode, or http://<fqdn>:<GRAFANA_PORT>/ in local mode
    grafana_auth = mon.get("GRAFANA_AUTH_CONFIG", "local.ini")
    grafana_port = mon.get("GRAFANA_PORT", "3000")
    if grafana_auth == "realm.ini" and pub_authority:
        grafana_url = f"https://{pub_authority}/grafana/"
    elif grafana_auth == "realm.ini":
        grafana_url = f"https://{fqdn}{port_suffix}/grafana/"
    else:
        grafana_url = f"http://{fqdn}:{grafana_port}/"

    # Perses: always HTTPS on PERSES_PORT (default 3443)
    perses_port = mon.get("PERSES_PORT", "3443")
    perses_host = pub_host if (mon.get("PERSES_IDP") == "krate" and pub_host) else fqdn
    perses_url = f"https://{perses_host}:{perses_port}/"

    # Loki Explore inside Grafana
    loki_explore_url = f"{grafana_url.rstrip('/')}/explore"

    return {
        "kafbat_url": kafbat_url,
        "grafana_url": grafana_url,
        "perses_url": perses_url,
        "loki_url": loki_explore_url,
    }


DEFAULT_ACCEPTANCE_GATES = [
    {
        "id": "GATE-1",
        "scope": "CLI & Bash Syntax",
        "check": "bash -n kraft/krate epc/krate & helper parity",
        "status": "not_run",
        "detail": "Not run yet",
    },
    {
        "id": "GATE-2",
        "scope": "Image Digest Pinning",
        "check": "scripts/check-digests.py across templates & compose",
        "status": "not_run",
        "detail": "Not run yet",
    },
    {
        "id": "GATE-3",
        "scope": "Compose Configuration",
        "check": "docker compose config --quiet validation",
        "status": "not_run",
        "detail": "Not run yet",
    },
    {
        "id": "GATE-4",
        "scope": "Air-Gapped Offline Policy",
        "check": "Zero CDN/external URLs in UI & static assets",
        "status": "not_run",
        "detail": "Not run yet",
    },
    {
        "id": "GATE-5",
        "scope": "Identity & SSO Invariants",
        "check": "Keycloak realm, TLS, & proxy headers verification",
        "status": "not_run",
        "detail": "Not run yet",
    },
]


class StructuredDataCollector:
    def __init__(self, workspace_mgr: WorkspaceManager):
        self.ws_mgr = workspace_mgr
        self._gates_lock = threading.Lock()
        self.gate_results: List[dict] = [dict(g) for g in DEFAULT_ACCEPTANCE_GATES]
        self.gates_last_run: Optional[float] = None

    @staticmethod
    def _install_marker_exists(ctx: OperationContext, name: str) -> bool:
        if ctx.runtime_kind == "checkout":
            return False
        receipt = os.path.join(ctx.install_dir, "auth", name)
        try:
            return stat.S_ISREG(os.lstat(receipt).st_mode)
        except OSError:
            return False

    @staticmethod
    def _package_attempt_exists(ctx: OperationContext) -> bool:
        if ctx.runtime_kind == "checkout":
            return False
        receipt = os.path.join(ctx.install_dir, ".install-attempt")
        try:
            return stat.S_ISREG(os.lstat(receipt).st_mode)
        except OSError:
            return False

    @classmethod
    def _install_incomplete(cls, ctx: OperationContext) -> bool:
        return cls._install_marker_exists(ctx, ".install-in-progress") or (
            ctx.runtime_kind == "package_uninstalled" and cls._package_attempt_exists(ctx)
        )

    @classmethod
    def _install_complete(cls, ctx: OperationContext) -> bool:
        return (cls._install_marker_exists(ctx, ".install-complete")
                and not cls._install_marker_exists(ctx, ".install-in-progress"))

    @staticmethod
    def _ws_dict_from_context(ctx: OperationContext) -> Dict[str, Any]:
        return {
            "source_dir": ctx.source_dir,
            "install_dir": ctx.install_dir,
            "effective_dir": ctx.effective_dir,
            "installation_id": ctx.installation_id,
            "edition": ctx.edition,
            "runtime_kind": ctx.runtime_kind,
            "is_package": ctx.is_package,
            "is_installed": ctx.is_installed,
            "env_path": ctx.env_path,
            "monitoring_env_path": ctx.monitoring_env_path,
            "config_revision": ctx.config_revision,
            "has_draft": ctx.has_draft,
            "pending_services": list(ctx.pending_services),
            "recovery_required": ctx.recovery_required,
            "recovery_summary": ctx.recovery_summary,
            "projects": {
                "cluster": ctx.cluster_project,
                "monitoring": ctx.monitoring_project,
            },
        }

    def get_gates(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        if _ops_helper is not None:
            ws_dict = self._ws_dict_from_context(ctx)
            repo_for_ws = REPO_ROOT if ctx.runtime_kind == "checkout" else ""
            return _ops_helper.read_verification_state(ws_dict, repo_dir=repo_for_ws)

        with self._gates_lock:
            gates_copy = [dict(g) for g in self.gate_results]
            last_run = self.gates_last_run
        passed = sum(1 for g in gates_copy if g["status"] == "passed")
        failed = sum(1 for g in gates_copy if g["status"] == "failed")
        not_run = sum(1 for g in gates_copy if g["status"] not in ("passed", "failed"))
        overall = "failed" if failed > 0 else ("passed" if passed == len(gates_copy) and gates_copy else "not_run")
        return {
            "status": overall,
            "passed": passed,
            "failed": failed,
            "not_run": not_run,
            "last_run": last_run,
            "gates": gates_copy,
            "checks": gates_copy,
            "history": [],
        }

    def update_gate(self, gate_id: str, status: str, detail: str = "") -> None:
        with self._gates_lock:
            for g in self.gate_results:
                if g["id"] == gate_id:
                    g["status"] = status
                    if detail:
                        g["detail"] = detail
                    break
            self.gates_last_run = time.time()

    def reset_gates(self) -> None:
        with self._gates_lock:
            self.gate_results = [dict(g) for g in DEFAULT_ACCEPTANCE_GATES]
            self.gates_last_run = None

    def get_alerts(
        self,
        monitoring_state: str = "down",
        mon_env: Optional[dict] = None,
        context: Optional[OperationContext] = None,
    ) -> dict:
        ctx = context or self.ws_mgr.get_context()
        if _ops_helper is not None:
            ws_dict = self._ws_dict_from_context(ctx)
            return _ops_helper.evaluate_alerts(
                ws_dict,
                monitoring_state=monitoring_state,
                mon_env=mon_env,
            )

        return {
            "evaluated": False,
            "status": "unknown",
            "summary": "Unknown",
            "rules": {},
            "rule_list": [],
        }

    @staticmethod
    def get_host_info(context: Optional[OperationContext] = None) -> Dict[str, Any]:
        target_path = "/"
        if context and context.effective_dir and os.path.exists(context.effective_dir):
            target_path = context.effective_dir

        try:
            du = shutil.disk_usage(target_path)
            disk_info = {
                "total_gb": round(du.total / (1024**3), 2),
                "used_gb": round(du.used / (1024**3), 2),
                "free_gb": round(du.free / (1024**3), 2),
                "percent": round((du.used / du.total) * 100, 1) if du.total else 0.0,
            }
        except Exception:
            disk_info = {"total_gb": 0.0, "used_gb": 0.0, "free_gb": 0.0, "percent": 0.0}

        mem_total = 0
        mem_avail = 0
        if os.path.exists("/proc/meminfo"):
            try:
                with open("/proc/meminfo", "r", encoding="utf-8") as f:
                    for line in f:
                        if line.startswith("MemTotal:"):
                            mem_total = int(line.split()[1]) * 1024
                        elif line.startswith("MemAvailable:"):
                            mem_avail = int(line.split()[1]) * 1024
            except Exception:
                pass
        if mem_total == 0:
            try:
                pages = os.sysconf("SC_PHYS_PAGES")
                page_size = os.sysconf("SC_PAGE_SIZE")
                mem_total = pages * page_size
                mem_avail = mem_total // 2
            except Exception:
                pass

        mem_used = max(0, mem_total - mem_avail)
        mem_pct = round((mem_used / mem_total) * 100, 1) if mem_total else 0.0

        primary_ip = "127.0.0.1"
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(0.5)
                s.connect(("10.255.255.255", 1))
                primary_ip = s.getsockname()[0]
        except Exception:
            try:
                primary_ip = socket.gethostbyname(socket.gethostname())
            except Exception:
                pass

        hostname = socket.gethostname()
        fqdn = hostname
        try:
            candidate_fqdn = socket.getfqdn()
            if candidate_fqdn and candidate_fqdn != "localhost" and not candidate_fqdn.endswith(".arpa"):
                fqdn = candidate_fqdn
        except Exception:
            pass

        machine = platform.machine().lower()
        norm_arch = "arm64" if machine in ("arm64", "aarch64") else ("amd64" if machine in ("x86_64", "amd64") else machine)

        return {
            "hostname": hostname,
            "fqdn": fqdn,
            "primary_ip": primary_ip,
            "os": platform.system(),
            "os_release": platform.release(),
            "arch": norm_arch,
            "cpu_cores": os.cpu_count() or 1,
            "memory": {
                "total_gb": round(mem_total / (1024**3), 2),
                "available_gb": round(mem_avail / (1024**3), 2),
                "used_gb": round(mem_used / (1024**3), 2),
                "percent": mem_pct,
            },
            "disk": disk_info,
        }

    def get_status(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        ws_path = ctx.working_dir
        variant = ctx.edition
        cfg = self.get_config(context=ctx)
        env = cfg.get("env", {})
        mon = cfg.get("monitoring_env", {})
        expected_project = env.get("KRATE_PROJECT") or ctx.cluster_project or f"krate-{variant}"
        expected_mon_project = ctx.monitoring_project or f"krate-{variant}-monitoring"

        containers = []
        cluster_state = "unknown"
        docker_inspected = False
        direct_ok, sg_needed = check_docker_socket_permission()
        docker_prefix = ["sg", "docker", "-c"] if sg_needed else []
        fmt = "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.State}}\t{{.Ports}}\t{{.Label \"com.docker.compose.service\"}}\t{{.Label \"com.docker.compose.project\"}}\t{{.ID}}"

        try:
            cmd = (
                docker_prefix
                + [
                    "docker",
                    "ps",
                    "-a",
                    "--format",
                    fmt,
                ]
                if not docker_prefix
                else ["sg", "docker", "-c", f"docker ps -a --format '{fmt}'"]
            )
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=8,
            )
            if res.returncode == 0:
                docker_inspected = True
                rows = [line.split("\t") for line in res.stdout.splitlines() if line]
                # Earlier installations kept a Compose project named after the
                # package. The fixed broker name identifies its active project
                # before prepare has recorded KRATE_PROJECT in .env.
                if (not env.get("KRATE_PROJECT") and not os.environ.get("KRATE_PROJECT")
                        and ctx.cluster_project == f"krate-{variant}"):
                    anchor = "krate-broker-92" if variant == "kraft" else "epc-broker-92"
                    owners = {row[6] for row in rows if len(row) > 6 and row[0] == anchor
                              and row[5] in ("", "kafka-92") and row[6]}
                    if len(owners) == 1:
                        expected_project = owners.pop()
                for parts in rows:
                    name = parts[0]
                    svc_label = parts[5] if len(parts) > 5 else ""
                    proj_label = parts[6] if len(parts) > 6 else ""
                    cid = parts[7] if len(parts) > 7 else ""

                    # Exclude containers that explicitly belong to the other edition
                    if proj_label and proj_label not in (expected_project, expected_mon_project):
                        if proj_label.startswith("krate-"):
                            continue
                    if variant == "kraft" and name.startswith("epc-"):
                        continue
                    if variant == "epc" and (
                        name.startswith("krate-broker-")
                        or name in ("krate-kafbat", "krate-proxy")
                        or name.startswith("krate-kraft-")
                    ):
                        continue

                    if (
                        name.startswith("krate-")
                        or name.startswith("epc-")
                        or "broker" in name
                        or "kafka" in name
                        or "proxy" in name
                        or "keycloak" in name
                        or proj_label in (expected_project, expected_mon_project)
                    ):
                        status_str = parts[2] if len(parts) > 2 else ""
                        state = parts[3] if len(parts) > 3 else "unknown"
                        ports = parts[4] if len(parts) > 4 else ""
                        service_name = _derive_compose_service(name, svc_label)

                        health = "unknown"
                        if "(healthy)" in status_str:
                            health = "healthy"
                        elif "(unhealthy)" in status_str:
                            health = "unhealthy"
                        elif "(health: starting)" in status_str:
                            health = "starting"

                        containers.append({
                            "name": name,
                            "service": service_name,
                            "project": proj_label,
                            "container_id": cid,
                            "image": parts[1] if len(parts) > 1 else "",
                            "status": status_str,
                            "state": state,
                            "health": health,
                            "ports": ports,
                        })

                required = ["kafka-92", "kafka-93", "kafka-ui", "proxy"]
                if variant == "kraft":
                    required[2:2] = ["kafka-94", "kafka-95"]
                core_states = []
                for service in required:
                    matches = [c for c in containers if c["project"] == expected_project
                               and c["service"] == service]
                    if any(c["state"] == "running" and c["health"] == "healthy" for c in matches):
                        core_states.append("ready")
                    elif any(c["state"] == "running" and c["health"] == "starting" for c in matches):
                        core_states.append("starting")
                    elif any(c["state"] == "running" for c in matches):
                        core_states.append("unhealthy")
                    else:
                        core_states.append("stopped")
                if all(value == "ready" for value in core_states):
                    cluster_state = "running"
                elif all(value in ("ready", "starting") for value in core_states):
                    cluster_state = "starting"
                elif any(value != "stopped" for value in core_states):
                    cluster_state = "degraded"
                else:
                    cluster_state = "stopped"
        except Exception:
            pass

        monitoring_state = "down"
        try:
            m_containers = [c for c in containers if "grafana" in c["name"] or "prometheus" in c["name"]]
            if any(c["state"] == "running" for c in m_containers):
                monitoring_state = "up"
        except Exception:
            pass

        def identity_service_health(identity_service: str) -> str:
            if not docker_inspected:
                return "unknown"
            identity_matches = [c for c in containers if c["project"] == expected_project and c["service"] == identity_service]
            if not identity_matches:
                return "absent"
            if any(c["state"] == "running" and c["health"] == "unhealthy" for c in identity_matches):
                return "unhealthy"
            if any(c["state"] == "running" and c["health"] == "healthy" for c in identity_matches):
                return "healthy"
            if any(c["state"] == "running" for c in identity_matches):
                return "starting"
            return "stopped"

        identity_state = identity_service_health("keycloak")

        try:
            usage = shutil.disk_usage(ws_path)
            disk_info = {
                "total_gb": round(usage.total / (1024**3), 2),
                "used_gb": round(usage.used / (1024**3), 2),
                "free_gb": round(usage.free / (1024**3), 2),
                "percent": round((usage.used / usage.total) * 100, 1),
            }
        except Exception:
            disk_info = {"total_gb": 0, "used_gb": 0, "free_gb": 0, "percent": 0.0}

        portals = _build_portal_urls(env, mon)
        alerts = self.get_alerts(monitoring_state, mon, context=ctx)
        mut_active, _ = self.ws_mgr.has_active_mutation()

        return {
            "edition": variant,
            "workspace": ws_path,
            "source_dir": ctx.source_dir,
            "install_dir": ctx.install_dir,
            "effective_dir": ctx.effective_dir,
            "installation_id": ctx.installation_id,
            "runtime_kind": ctx.runtime_kind,
            "is_package": ctx.is_package,
            "is_installed": ctx.is_installed,
            "install_complete": self._install_complete(ctx),
            "install_incomplete": self._install_incomplete(ctx),
            "install_attempt_incomplete": ctx.is_installed and self._package_attempt_exists(ctx),
            "krate_home": ctx.install_dir,
            "config_revision": ctx.config_revision,
            "mutation_active": mut_active,
            "cluster_state": cluster_state,
            "containers": containers,
            "monitoring": {"state": monitoring_state},
            "identity": {
                "enabled": None if identity_state == "unknown" else identity_state != "absent",
                "state": identity_state,
                "database": identity_service_health("keycloak-db"),
                "watchdog": identity_service_health("idp-watch"),
            },
            "disk": disk_info,
            "host": self.get_host_info(context=ctx),
            "portals": portals,
            "alerts": alerts,
        }

    def get_doctor(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        ws_path = ctx.working_dir
        checks = []
        problems = 0

        # Check Docker CLI
        docker_bin = shutil.which("docker")
        if docker_bin:
            try:
                out = subprocess.check_output([docker_bin, "--version"], text=True, timeout=5)
                m = re.search(r"(\d+\.\d+\.\d+)", out)
                dv = m.group(1) if m else "found"
                checks.append({
                    "name": "Docker Engine",
                    "status": "ok",
                    "message": f"Docker {dv}",
                    "fix_action": None,
                })
            except Exception as e:
                checks.append({
                    "name": "Docker Engine",
                    "status": "warn",
                    "message": f"Failed checking version: {e}",
                    "fix_action": "docker-install",
                })
                problems += 1
        else:
            checks.append({
                "name": "Docker Engine",
                "status": "error",
                "message": "Docker not found in PATH",
                "fix_action": "docker-install",
            })
            problems += 1

        # Check Docker Daemon
        direct_ok, sg_needed = check_docker_socket_permission()
        if direct_ok:
            checks.append({
                "name": "Docker Daemon",
                "status": "ok",
                "message": "Daemon running and accessible directly",
                "fix_action": None,
            })
        elif sg_needed:
            checks.append({
                "name": "Docker Daemon",
                "status": "warn",
                "message": "Socket accessible only via sg docker (group membership pending)",
                "fix_action": "newgrp-docker",
            })
        else:
            checks.append({
                "name": "Docker Daemon",
                "status": "error",
                "message": "Daemon not accessible (try: sudo systemctl start docker)",
                "fix_action": "start-docker",
            })
            problems += 1

        # Check Docker Compose
        compose_found = False
        try:
            out = subprocess.check_output(["docker", "compose", "version"], text=True, timeout=5)
            compose_found = True
            checks.append({
                "name": "Docker Compose",
                "status": "ok",
                "message": out.strip(),
                "fix_action": None,
            })
        except Exception:
            if shutil.which("docker-compose"):
                compose_found = True
                checks.append({
                    "name": "Docker Compose",
                    "status": "ok",
                    "message": "docker-compose (standalone v1)",
                    "fix_action": None,
                })

        if not compose_found:
            checks.append({
                "name": "Docker Compose",
                "status": "error",
                "message": "Docker Compose plugin not found",
                "fix_action": "docker-install",
            })
            problems += 1

        # Check Compose File
        compose_file = os.path.join(ws_path, "docker-compose.yml")
        if os.path.isfile(compose_file):
            checks.append({
                "name": "Compose File",
                "status": "ok",
                "message": f"docker-compose.yml present in {ws_path}",
                "fix_action": None,
            })
        else:
            checks.append({
                "name": "Compose File",
                "status": "error",
                "message": f"docker-compose.yml missing in {ws_path}",
                "fix_action": None,
            })
            problems += 1

        # Check TLS Certificates
        cert_file = os.path.join(ws_path, "certs", "server.crt")
        key_file = os.path.join(ws_path, "certs", "server.key")
        if os.path.isfile(cert_file) and os.path.isfile(key_file):
            cert_valid = True
            cert_msg = "certs/server.crt and server.key present"
            if shutil.which("openssl"):
                try:
                    chk = subprocess.run(
                        ["openssl", "x509", "-checkend", "0", "-noout", "-in", cert_file],
                        capture_output=True,
                        text=True,
                        timeout=5,
                        check=False,
                    )
                    if chk.returncode != 0:
                        cert_valid = False
                        cert_msg = "certs/server.crt is expired or invalid"
                except (OSError, subprocess.TimeoutExpired):
                    cert_valid = False
                    cert_msg = "certs/server.crt could not be validated with openssl"
            if cert_valid:
                checks.append({
                    "name": "TLS Certificate",
                    "status": "ok",
                    "message": cert_msg,
                    "fix_action": None,
                })
            else:
                checks.append({
                    "name": "TLS Certificate",
                    "status": "error",
                    "message": cert_msg,
                    "fix_action": "gen-cert",
                })
                problems += 1
        else:
            checks.append({
                "name": "TLS Certificate",
                "status": "warn",
                "message": "TLS certificate or key missing",
                "fix_action": "gen-cert",
            })
            problems += 1

        # Check .env
        env_file = os.path.join(ws_path, ".env")
        if os.path.isfile(env_file):
            checks.append({
                "name": "Configuration",
                "status": "ok",
                "message": ".env file configured",
                "fix_action": None,
            })
        else:
            checks.append({
                "name": "Configuration",
                "status": "warn",
                "message": ".env file missing (will be generated on start/install)",
                "fix_action": "init-env",
            })

        # Check Offline Images inventory against images.lock.tsv or pinned *_IMAGE entries
        checks.append(self._check_offline_images_doctor(ctx, ws_path, direct_ok, sg_needed))

        # Check Package Installation status when running from an extracted bundle
        if ctx.runtime_kind in ("package_uninstalled", "installed"):
            if ctx.is_installed and ctx.effective_dir and self._install_complete(ctx):
                attempt_pending = self._package_attempt_exists(ctx)
                checks.append({
                    "name": "Package Installation",
                    "status": "warn" if attempt_pending else "ok",
                    "message": (f"Previous install completed in {ctx.install_dir}; the latest attempt has not completed"
                                if attempt_pending else f"Install completed in {ctx.install_dir}"),
                    "fix_action": None,
                })
            elif self._install_incomplete(ctx):
                checks.append({
                    "name": "Package Installation",
                    "status": "error",
                    "message": f"Install in {ctx.install_dir} was interrupted or failed. Retry Install after fixing the job error.",
                    "fix_action": "install",
                })
                problems += 1
            elif ctx.is_installed:
                checks.append({
                    "name": "Package Installation",
                    "status": "warn",
                    "message": f"Release files exist in {ctx.install_dir}; older installations have no completion record. Check live health before use.",
                    "fix_action": None,
                })
                problems += 1
            else:
                checks.append({
                    "name": "Package Installation",
                    "status": "warn",
                    "message": f"Bundle not installed into {ctx.install_dir} yet (run krate install before start)",
                    "fix_action": "install",
                })
                problems += 1
            if ctx.is_installed and self._package_attempt_exists(ctx):
                checks.append({
                    "name": "Install Attempt",
                    "status": "error",
                    "message": "Install or upgrade failed or was interrupted. Previous installation files remain present; inspect the job error, verify live health, and retry Install.",
                    "fix_action": "install",
                })
                problems += 1

        if ctx.edition == "epc":
            settings_paths = (ctx.env_path, os.path.join(ctx.source_dir, ".env"),
                              os.path.join(ctx.source_dir, ".env.template"))
            settings = next((path for path in settings_paths if path and os.path.isfile(path)),
                            os.path.join(ctx.source_dir, ".env"))
            guard_paths = (os.path.join(ctx.source_dir, "storage-guard.sh"),
                           os.path.join(ws_path, "storage-guard.sh"))
            guard = next((path for path in guard_paths if os.path.isfile(path)), None)
            message = "Use a guarded EPC package and stage the expected filesystem UUID in its .env."
            healthy = False
            if guard:
                try:
                    result = subprocess.run(["bash", guard, "site", settings], text=True,
                                            capture_output=True, timeout=5, check=False)
                    healthy = result.returncode == 0
                    message = ("Mounted EPC filesystem matches the configured UUID." if healthy
                               else result.stderr.strip() or "EPC storage verification failed.")
                except (OSError, subprocess.TimeoutExpired):
                    message = "Could not verify the mounted EPC filesystem; run krate doctor on the host."
            checks.append({
                "name": "EPC Data Mount",
                "status": "ok" if healthy else "error",
                "message": message,
                "fix_action": None,
            })
            if not healthy:
                problems += 1

        return {
            "ok": problems == 0,
            "problems_count": problems,
            "checks": checks,
            "effective_dir": ctx.effective_dir,
            "runtime_kind": ctx.runtime_kind,
        }

    @staticmethod
    def _check_offline_images_doctor(
        ctx: OperationContext,
        ws_path: str,
        direct_ok: bool,
        sg_needed: bool,
    ) -> dict:
        search_dirs = []
        for candidate in (ws_path, ctx.effective_dir, ctx.source_dir):
            if candidate and os.path.isdir(candidate) and candidate not in search_dirs:
                search_dirs.append(candidate)

        bundle_tars: List[str] = []
        for base in search_dirs:
            img_dir = os.path.join(base, "images")
            if os.path.isdir(img_dir):
                try:
                    tars = [f for f in os.listdir(img_dir) if f.endswith(".tar")]
                    if tars:
                        bundle_tars = tars
                        break
                except OSError:
                    pass

        expected_pairs: List[Tuple[str, str]] = []
        for base in search_dirs:
            lock_path = os.path.join(base, "images.lock.tsv")
            if os.path.isfile(lock_path):
                try:
                    with open(lock_path, "r", encoding="utf-8", errors="replace") as f:
                        header = None
                        for raw_line in f:
                            line = raw_line.rstrip("\r\n")
                            if not line.strip():
                                continue
                            cols = line.split("\t")
                            if header is None:
                                header = cols
                                continue
                            row = dict(zip(header, cols))
                            ref = (row.get("runtime_reference") or row.get("source_reference") or "").strip()
                            img_id = (row.get("image_id") or "").strip()
                            if ref:
                                expected_pairs.append((ref, img_id))
                    if expected_pairs:
                        break
                except OSError:
                    pass

        if not expected_pairs:
            for base in search_dirs:
                for env_name in (".env", ".env.template"):
                    env_candidate = os.path.join(base, env_name)
                    if os.path.isfile(env_candidate):
                        try:
                            with open(env_candidate, "r", encoding="utf-8", errors="replace") as f:
                                for raw_line in f:
                                    line = raw_line.strip()
                                    if not line or line.startswith("#") or "=" not in line:
                                        continue
                                    k, v = line.split("=", 1)
                                    k = k.strip()
                                    v = v.strip().strip("'\"")
                                    if re.fullmatch(r"[A-Z0-9_]+_IMAGE", k) and v:
                                        expected_pairs.append((v, ""))
                        except OSError:
                            pass
                    if expected_pairs:
                        break
                if expected_pairs:
                    break

        if expected_pairs and (direct_ok or sg_needed):
            refs = [ref for ref, _ in expected_pairs]
            inspect_cmd = ["docker", "image", "inspect", "--format", "{{.Id}}", *refs]
            if not direct_ok and sg_needed:
                inspect_cmd = ["sg", "docker", "-c", shlex.join(inspect_cmd)]
            try:
                res = subprocess.run(inspect_cmd, capture_output=True, text=True, timeout=8, check=False)
                actual_ids = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
                if res.returncode == 0 and len(actual_ids) == len(expected_pairs):
                    id_mismatch = any(
                        expected_id and actual_id != expected_id
                        for (_, expected_id), actual_id in zip(expected_pairs, actual_ids)
                    )
                    if not id_mismatch:
                        return {
                            "name": "Offline Images",
                            "status": "ok",
                            "message": f"All {len(expected_pairs)} pinned image(s) verified in Docker",
                            "fix_action": None,
                        }
                return {
                    "name": "Offline Images",
                    "status": "warn",
                    "message": f"One or more of {len(expected_pairs)} pinned image(s) not loaded in Docker",
                    "fix_action": "load-images" if bundle_tars else None,
                }
            except (OSError, subprocess.TimeoutExpired):
                pass

        if bundle_tars:
            return {
                "name": "Offline Images",
                "status": "warn",
                "message": f"{len(bundle_tars)} offline image archive(s) staged in images/",
                "fix_action": "load-images",
            }

        return {
            "name": "Offline Images",
            "status": "info",
            "message": "No offline image lock or archives in workspace",
            "fix_action": None,
        }

    def _resolve_config_file_path(
        self,
        target: str = ".env",
        context: Optional[OperationContext] = None,
    ) -> str:
        ctx = context or self.ws_mgr.get_context()
        ws_path = ctx.working_dir
        if target in ("monitoring/.env", "monitoring"):
            if ctx.monitoring_env_path:
                return ctx.monitoring_env_path
            ws_mon_dir = os.path.join(ws_path, "monitoring")
            parent_mon_dir = os.path.join(os.path.dirname(ws_path), "monitoring")
            if os.path.isdir(ws_mon_dir):
                return os.path.join(ws_mon_dir, ".env")
            if os.path.isdir(parent_mon_dir):
                return os.path.join(parent_mon_dir, ".env")
            return os.path.join(ws_mon_dir, ".env")
        if ctx.env_path:
            return ctx.env_path
        return os.path.join(ws_path, ".env")

    def get_config(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        krate_bin, ws_path = ctx.cli_for_action("config")
        if os.path.isfile(krate_bin) and os.access(krate_bin, os.X_OK):
            try:
                res = subprocess.run(
                    [krate_bin, "config", "show", "--json"],
                    cwd=ws_path,
                    env=ctx.subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if res.returncode == 0 and res.stdout.strip():
                    data = json.loads(res.stdout.strip())
                    if isinstance(data, dict):
                        return data
            except Exception:
                pass

        env_file = self._resolve_config_file_path(".env", context=ctx)
        if not os.path.isfile(env_file) and os.path.isfile(os.path.join(ws_path, ".env.template")):
            env_source = os.path.join(ws_path, ".env.template")
        else:
            env_source = env_file

        mon_env_file = self._resolve_config_file_path("monitoring/.env", context=ctx)
        if not os.path.isfile(mon_env_file):
            mon_tpl = mon_env_file + ".template"
            mon_source = mon_tpl if os.path.isfile(mon_tpl) else mon_env_file
        else:
            mon_source = mon_env_file

        def parse_env(path):
            if not os.path.isfile(path):
                return {}
            parsed_env = {}
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" in line:
                        k, v = line.split("=", 1)
                        parsed_env[k.strip()] = v.strip().strip("'\"")
            return parsed_env

        def read_raw(path):
            if not os.path.isfile(path):
                return ""
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    return f.read()
            except Exception:
                return ""

        parsed_env = parse_env(env_source)
        return {
            "env": parsed_env,
            "monitoring_env": parse_env(mon_source),
            "raw_env": read_raw(env_source),
            "raw_monitoring_env": read_raw(mon_source),
            "idp_plan": KrateUIHandler._extract_installed_idp_site(ctx.effective_dir, parsed_env) or None,
            "config_revision": ctx.config_revision,
            "effective_dir": ctx.effective_dir,
            "runtime_kind": ctx.runtime_kind,
            "has_draft": ctx.has_draft,
            "pending_services": list(ctx.pending_services),
            "recovery_required": ctx.recovery_required,
            "recovery_summary": ctx.recovery_summary,
        }

    def run_config_operation(
        self,
        subcommand: str,
        payload: Optional[dict] = None,
        context: Optional[OperationContext] = None,
        timeout: int = 180,
    ) -> Tuple[int, Dict[str, Any]]:
        """
        Execute `krate config {plan|apply|draft|recover} [--stdin] --json`
        bound to the immutable OperationContext. Sensitive values travel over stdin only.
        """
        ctx = context or self.ws_mgr.get_context()
        if not ctx.effective_dir:
            return 1, {
                "schema_version": 1,
                "state": "failed",
                "error_code": "uninstalled_package",
                "error": "Package is not installed yet. Run 'krate install' before modifying configuration.",
                "effective_dir": None,
            }
        krate_bin, ws_path = ctx.cli_for_action("config")
        cmd = [krate_bin, "config", subcommand]
        if subcommand in ("plan", "apply", "draft"):
            cmd.append("--stdin")
        cmd.append("--json")
        direct_ok, sg_needed = check_docker_socket_permission()
        if not direct_ok and sg_needed:
            cmd = ["sg", "docker", "-c", shlex.join(cmd)]
        stdin_str = json.dumps(payload or {}) if subcommand in ("plan", "apply", "draft") else None
        try:
            res = subprocess.run(
                cmd,
                cwd=ws_path,
                env=ctx.subprocess_env(),
                input=stdin_str,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            out_text = (res.stdout or "").strip()
            if out_text:
                try:
                    parsed = json.loads(out_text)
                    if isinstance(parsed, dict):
                        return res.returncode, parsed
                except ValueError:
                    pass
            err_msg = (res.stderr or out_text or f"krate config {subcommand} failed (exit {res.returncode})").strip()
            return (res.returncode or 1), {
                "schema_version": 1,
                "state": "failed",
                "error": err_msg,
                "effective_dir": ctx.effective_dir,
            }
        except Exception as exc:
            return 1, {
                "schema_version": 1,
                "state": "failed",
                "error": str(exc),
                "effective_dir": ctx.effective_dir,
            }

    def get_credentials(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        cfg = self.get_config(context=ctx)
        env = cfg["env"]
        mon = cfg["monitoring_env"]
        portals = _build_portal_urls(env, mon)

        creds = {
            "ui": {
                "url": portals["kafbat_url"],
                "auth_config": env.get("KAFKA_UI_AUTH_CONFIG", "local.yml"),
                "username": env.get("KAFKA_UI_USER", "admin"),
                "password": env.get("KAFKA_UI_PASSWORD", ""),
            },
            "monitoring": {
                "grafana_url": portals["grafana_url"],
                "grafana_user": mon.get("GRAFANA_USER", "admin"),
                "grafana_password": mon.get("GRAFANA_PASSWORD", ""),
                "grafana_auth_config": mon.get("GRAFANA_AUTH_CONFIG", "local.ini"),
                "perses_url": portals["perses_url"],
                "perses_user": mon.get("PERSES_ADMIN_USER", "admin"),
                "perses_password": mon.get("PERSES_ADMIN_PASSWORD", ""),
                "loki_url": portals["loki_url"],
            },
            "identity": {
                "public_url": env.get("KEYCLOAK_PUBLIC_URL", ""),
                "admin_user": env.get("KEYCLOAK_ADMIN_USER", "admin"),
                "admin_password": env.get("KEYCLOAK_ADMIN_PASSWORD", ""),
                "realm": "krate",
            },
            "portals": portals,
        }
        return creds

    @staticmethod
    def _resolve_workspace_bootstrap(ws_path: str, variant: str, container_name: str) -> str:
        """
        Determines the configured internal bootstrap listener for the active workspace and broker container.
        """
        configured_bootstrap = ""
        krate_file = os.path.join(ws_path, "krate")
        if os.path.isfile(krate_file):
            try:
                with open(krate_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        m = re.match(r'^BOOTSTRAP=["\']([^"\']+)["\']', line.strip())
                        if m:
                            configured_bootstrap = m.group(1).strip()
                            break
            except Exception:
                pass

        if not configured_bootstrap:
            if variant == "epc":
                configured_bootstrap = "kafka-92:19092,kafka-93:19093"
            else:
                configured_bootstrap = "kafka-92:9092,kafka-93:9093,kafka-94:9094,kafka-95:9095"

        endpoints = [ep.strip() for ep in configured_bootstrap.split(",") if ep.strip()]
        m_node = re.search(r"broker-(\d+)$", container_name or "")
        if m_node and endpoints:
            svc_prefix = f"kafka-{m_node.group(1)}:"
            preferred = [ep for ep in endpoints if ep.startswith(svc_prefix)]
            others = [ep for ep in endpoints if not ep.startswith(svc_prefix)]
            if preferred:
                endpoints = preferred + others
        return ",".join(endpoints)

    def get_kafka_auth_status(self, context: Optional[OperationContext] = None) -> dict:
        """Read the CLI's secret-free Kafka security status for the active workspace."""
        ctx = context or self.ws_mgr.get_context()
        krate_bin, ws_path = ctx.cli_for_action("kafka")
        cmd = [krate_bin, "kafka", "auth", "status"]
        _, sg_needed = check_docker_socket_permission()
        if sg_needed:
            cmd = ["sg", "docker", "-c", shlex.join(cmd)]
        try:
            res = subprocess.run(
                cmd,
                cwd=ws_path,
                env=ctx.subprocess_env(),
                capture_output=True,
                text=True,
                timeout=40,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {
                "mode": "unknown",
                "healthy": False,
                "error": "Kafka security status could not be read. Check the Krate CLI and broker logs.",
            }

        output = res.stdout
        mode_match = re.search(r"^Kafka Authentication Mode: (local|oauth_ssl)$", output, re.MULTILINE)
        listener_match = re.search(r"^Listener Security Protocol Map: ([A-Z_:,]+)$", output, re.MULTILINE)
        mode = mode_match.group(1) if mode_match else "unknown"
        certificate = {}
        for line in output.splitlines():
            if line.startswith("{"):
                try:
                    metadata = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(metadata, dict):
                    certificate = {
                        key: str(metadata[key])
                        for key in ("serial", "subject", "not_after")
                        if key in metadata
                    }
                break

        broker_authenticated = "Broker is authenticated and responsive" in output
        exporter_configured = "krate-exporter user is configured" in output
        healthy = res.returncode == 0 and mode in ("local", "oauth_ssl")
        if mode == "local":
            healthy = healthy and "Local brokers are responsive over plaintext" in output
        elif mode == "oauth_ssl":
            healthy = healthy and broker_authenticated and exporter_configured and bool(certificate.get("serial"))

        result = {
            "mode": mode,
            "healthy": healthy,
            "listener_protocols": listener_match.group(1) if listener_match else "unknown",
            "certificate": certificate,
            "broker_authenticated": broker_authenticated,
            "exporter_configured": exporter_configured,
        }
        if not healthy:
            result["error"] = "Kafka security status is incomplete or failed; inspect the CLI output and broker logs."
        return result

    def run_kafka_client_cli(
        self,
        subcommand: str,
        args: List[str],
        context: Optional[OperationContext] = None,
        timeout: int = 40,
    ) -> subprocess.CompletedProcess:
        """Execute `krate kafka client <subcommand> ...`, wrapping with `sg docker` when required."""
        ctx = context or self.ws_mgr.get_context()
        krate_bin, ws_path = ctx.cli_for_action("kafka")
        cmd = [krate_bin, "kafka", "client", subcommand, *args]
        direct_ok, sg_needed = check_docker_socket_permission()
        if not direct_ok and sg_needed:
            cmd = ["sg", "docker", "-c", shlex.join(cmd)]
        return subprocess.run(
            cmd,
            cwd=ws_path,
            env=ctx.subprocess_env(),
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def get_kafka_client_status(self, client_id: str, context: Optional[OperationContext] = None) -> dict:
        """Read only the public lifecycle fields from a private managed client state."""
        ctx = context or self.ws_mgr.get_context()
        try:
            state_path = managed_kafka_client_state_path(client_id, ctx, check_dirs=False)
        except ValueError:
            return {"available": False, "error": "Studio managed client storage is unavailable. Inspect the workspace and user home."}
        try:
            validate_private_kafka_client_state(client_id, ctx)
        except ValueError:
            return {"available": False, "managed_state_path": state_path,
                    "error": "Managed client state is unavailable or unsafe. Inspect the managed location and permissions."}
        try:
            res = self.run_kafka_client_cli("status", ["--state", state_path], context=ctx, timeout=40)
            if res.returncode != 0:
                raise ValueError("Client status command failed")
            payload = json.loads(res.stdout)
            if not isinstance(payload, dict) or payload.get("client_id") != client_id:
                raise ValueError("Malformed client status")
            status = {key: payload.get(key) for key in KAFKA_CLIENT_STATUS_FIELDS}
            if not isinstance(status["rotation_due"], bool) or not isinstance(status["pending"], bool):
                raise ValueError("Malformed client status")
            for key in ("client_id", "last_rotation_error"):
                value = status[key]
                if value is not None and (not isinstance(value, str) or len(value) > 2048):
                    raise ValueError("Malformed client status")
            for key in ("secret_expires_at", "rotation_due_at", "seconds_until_expiry", "previous_valid_until"):
                if not isinstance(status[key], int) or isinstance(status[key], bool):
                    raise ValueError("Malformed client status")
            status["available"] = True
            status["managed_state_path"] = state_path
            return status
        except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError):
            return {"available": False, "managed_state_path": state_path,
                    "error": "Managed Kafka client status is unavailable. Inspect the CLI output and state file permissions."}

    def get_kafka_security_alerts(self, context: Optional[OperationContext] = None) -> dict:
        """Read active Kafka security alerts from private host-bound monitoring endpoints."""
        ctx = context or self.ws_mgr.get_context()
        mon = self.get_config(context=ctx).get("monitoring_env", {})
        expected_project = getattr(ctx, "monitoring_project", "")
        fmt = '{{.Label "com.docker.compose.project"}}\t{{.Label "com.docker.compose.service"}}\t{{.Ports}}'
        _, sg_needed = check_docker_socket_permission()
        docker_cmd = (["sg", "docker", "-c", f"docker ps --format '{fmt}'"] if sg_needed
                      else ["docker", "ps", "--format", fmt])
        owned_ports = {}
        if expected_project:
            try:
                listed = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=5)
                if listed.returncode == 0:
                    for line in listed.stdout.splitlines():
                        parts = line.split("\t", 2)
                        if len(parts) == 3 and parts[0] == expected_project:
                            owned_ports.setdefault(parts[1], set()).update(parts[2].split(", "))
            except (OSError, subprocess.TimeoutExpired):
                pass
        sources = (
            ("Prometheus", "PROM_BIND", "PROM_PORT", "9090", "/api/v1/alerts"),
            ("Loki", "LOKI_BIND", "LOKI_PORT", "3100", "/prometheus/api/v1/alerts"),
        )
        alerts = []
        unavailable = []
        for source, bind_key, port_key, default_port, route in sources:
            bind = str(mon.get(bind_key) or "127.0.0.1").strip()
            port = str(mon.get(port_key) or default_port).strip()
            if (bind not in ("127.0.0.1", "localhost", "::1") or len(port) > 5
                    or not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535):
                unavailable.append(source)
                continue
            host = "[::1]" if bind == "::1" else "127.0.0.1"
            mapped_port = f"{host}:{port}->{default_port}/tcp"
            if mapped_port not in owned_ports.get(source.lower(), set()):
                unavailable.append(source)
                continue
            try:
                req = urllib.request.Request(f"http://{host}:{port}{route}", headers={"Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=2) as response:
                    payload = json.load(response)
                source_alerts = payload.get("data", {}).get("alerts") if payload.get("status") == "success" else None
                if not isinstance(source_alerts, list):
                    raise ValueError("Malformed monitoring response")
                for item in source_alerts:
                    if not isinstance(item, dict):
                        continue
                    labels = item.get("labels") or {}
                    annotations = item.get("annotations") or {}
                    if not isinstance(labels, dict) or not isinstance(annotations, dict):
                        continue
                    name = labels.get("alertname")
                    if name not in KAFKA_SECURITY_ALERTS:
                        continue
                    state = item.get("state")
                    if state not in ("pending", "firing"):
                        continue
                    alerts.append({
                        "name": name,
                        "severity": labels.get("severity") if labels.get("severity") in ("critical", "warning", "info") else "warning",
                        "state": state,
                        "active_at": str(item.get("activeAt") or ""),
                        "summary": str(annotations.get("summary") or name),
                        "source": source,
                    })
            except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
                unavailable.append(source)
        return {"alerts": alerts, "unavailable_sources": unavailable, "complete": not unavailable}

    def get_lag(self, context: Optional[OperationContext] = None) -> dict:
        """Single-JVM batch execution of kafka-consumer-groups.sh --describe --all-groups."""
        ctx = context or self.ws_mgr.get_context()
        ws_path = ctx.working_dir
        variant = ctx.edition
        cfg = self.get_config(context=ctx)
        expected_project = cfg.get("env", {}).get("KRATE_PROJECT") or ctx.cluster_project or f"krate-{variant}"
        expected_prefix = "epc-broker-" if variant == "epc" else "krate-broker-"

        direct_ok, sg_needed = check_docker_socket_permission()
        use_sg = not direct_ok and sg_needed
        fmt = "{{.Names}}\t{{.Label \"com.docker.compose.project\"}}\t{{.Label \"com.docker.compose.service\"}}"

        broker_container = None
        try:
            ps_args = ["docker", "ps", "--filter", "name=broker", "--format", fmt]
            cmd = ["sg", "docker", "-c", shlex.join(ps_args)] if use_sg else ps_args
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                lines = [ln.strip() for ln in res.stdout.strip().split("\n") if ln.strip()]
                matched_workspace = []
                for ln in lines:
                    parts = ln.split("\t")
                    cname = parts[0].strip()
                    cproj = parts[1].strip() if len(parts) > 1 else ""
                    if cproj == expected_project and cname.startswith(expected_prefix):
                        matched_workspace.append(cname)
                if matched_workspace:
                    broker_container = sorted(matched_workspace)[0]
        except Exception:
            pass

        if not broker_container:
            return {"groups": [], "error": f"No running Kafka broker container found for workspace {variant}"}

        bootstrap_server = self._resolve_workspace_bootstrap(ws_path, variant, broker_container)

        try:
            exec_args = [
                "docker",
                "exec",
                "-e",
                "KAFKA_LOG4J_OPTS=",
                "-e",
                "JAVA_TOOL_OPTIONS=",
                broker_container,
                "/opt/kafka/bin/kafka-consumer-groups.sh",
                "--bootstrap-server",
                bootstrap_server,
                "--describe",
                "--all-groups",
            ]
            if cfg.get("env", {}).get("KAFKA_AUTH_MODE") == "oauth_ssl":
                exec_args.extend(["--command-config", "/mnt/shared/config/admin.properties"])
            if use_sg:
                cmd = ["sg", "docker", "-c", shlex.join(exec_args)]
            else:
                cmd = exec_args

            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            if res.returncode != 0:
                return {
                    "groups": [],
                    "error": f"Kafka lag query failed (exit {res.returncode}); verify broker authentication and configuration.",
                    "error_code": "lag_query_failed",
                }

            groups_map = {}
            in_config_log = False
            saw_header = False
            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                if not line:
                    continue
                if re.match(r"^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2},\d{3}\] INFO\b", line):
                    in_config_log = line.endswith("Config values:")
                    continue
                if in_config_log and re.fullmatch(r"[A-Za-z0-9_.-]+\s*=\s*.*", line):
                    continue
                if in_config_log and re.fullmatch(r"\(org\.apache\.kafka\.[A-Za-z0-9_.]+Config\)", line):
                    in_config_log = False
                    continue
                in_config_log = False
                if re.fullmatch(r"GROUP\s+TOPIC\s+PARTITION\s+CURRENT-OFFSET\s+LOG-END-OFFSET\s+LAG(?:\s+.*)?", line):
                    saw_header = True
                    continue
                if re.fullmatch(r"Consumer group '[^']+' has no active members\.", line):
                    continue
                parts = re.split(r"\s+", line)
                if (not saw_header or len(parts) < 6 or not parts[2].isdecimal()
                        or not all(value.isdecimal() or value == "-" for value in parts[3:6])):
                    return {
                        "groups": [],
                        "error": "Kafka lag response was incomplete or invalid; verify broker authentication and logs.",
                        "error_code": "invalid_lag_response",
                    }
                grp, topic, partition, cur_off, log_end, lag_val = parts[:6]
                cid = parts[6] if len(parts) > 6 else ""

                if grp not in groups_map:
                    groups_map[grp] = {
                        "group": grp,
                        "total_lag": 0,
                        "known_lag": 0,
                        "has_unknown_lag": False,
                        "partitions": [],
                        "status": "caught up",
                    }

                groups_map[grp]["partitions"].append({
                    "topic": topic,
                    "partition": partition,
                    "current_offset": None if cur_off == "-" else cur_off,
                    "log_end_offset": None if log_end == "-" else log_end,
                    "lag": None if lag_val == "-" else lag_val,
                    "consumer_id": cid,
                })
                if "-" in (cur_off, log_end, lag_val):
                    groups_map[grp]["has_unknown_lag"] = True
                if lag_val != "-":
                    groups_map[grp]["known_lag"] += int(lag_val)

            if in_config_log:
                return {
                    "groups": [],
                    "error": "Kafka lag response was incomplete or invalid; verify broker authentication and logs.",
                    "error_code": "invalid_lag_response",
                }

            for grp, data in groups_map.items():
                t_lag = data["known_lag"]
                if data["has_unknown_lag"]:
                    data["total_lag"] = None
                else:
                    data["total_lag"] = t_lag
                if t_lag == 0 and data["has_unknown_lag"]:
                    data["status"] = "unknown"
                elif t_lag == 0:
                    data["status"] = "caught up"
                elif t_lag < 1000:
                    data["status"] = "lagging"
                else:
                    data["status"] = "behind"

            return {
                "groups": list(groups_map.values()),
                "broker": broker_container,
                "bootstrap_server": bootstrap_server,
            }

        except Exception:
            return {
                "groups": [],
                "error": "Kafka lag query could not complete; verify Docker and broker availability.",
                "error_code": "lag_query_exception",
            }

    def get_identity_users(self, context: Optional[OperationContext] = None) -> dict:
        ctx = context or self.ws_mgr.get_context()
        ws_path = ctx.working_dir
        krate_bin = ctx.krate_bin
        cfg = self.get_config(context=ctx).get("env", {})
        admin_group = cfg.get("KEYCLOAK_ADMIN_GROUP") or "KRATE_ADMINS"
        viewer_group = cfg.get("KEYCLOAK_VIEWER_GROUP") or "KRATE_VIEWERS"

        if not os.path.exists(krate_bin):
            return {
                "users": [],
                "admin_group": admin_group,
                "viewer_group": viewer_group,
                "error": "krate CLI binary not found in workspace",
            }

        sub_env = ctx.subprocess_env()
        try:
            res = subprocess.run(
                [krate_bin, "identity", "users", "list"],
                cwd=ws_path,
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            if res.returncode != 0:
                return {
                    "users": [],
                    "admin_group": admin_group,
                    "viewer_group": viewer_group,
                    "error": res.stderr.strip() or res.stdout.strip() or "Identity directory query failed",
                }

            users = []
            for line in res.stdout.strip().split("\n"):
                line = line.strip()
                if not line or line.startswith("USERNAME"):
                    continue
                parts = re.split(r"\s+", line)
                if len(parts) >= 2:
                    username = parts[0]
                    enabled = parts[1].lower() == "true"
                    email = parts[2] if len(parts) > 2 else ""
                    user_groups = []
                    if len(parts) > 3:
                        user_groups = [g.strip() for g in parts[3].split(",") if g.strip()]
                    else:
                        try:
                            gres = subprocess.run(
                                [krate_bin, "identity", "users", "groups", username],
                                cwd=ws_path,
                                env=sub_env,
                                capture_output=True,
                                text=True,
                                timeout=10,
                            )
                            if gres.returncode == 0:
                                for gline in gres.stdout.splitlines():
                                    gname = gline.strip()
                                    if gname and gname.upper() not in ("NAME", "GROUP", "GROUPS"):
                                        user_groups.append(gname)
                        except Exception:
                            pass

                    if _ops_helper is not None:
                        is_admin, role = _ops_helper.map_user_role(user_groups, admin_group, viewer_group)
                    else:
                        clean_groups = [str(g).strip().lstrip("/") for g in user_groups if str(g).strip()]
                        is_admin = admin_group.strip().lstrip("/") in clean_groups
                        is_viewer = not is_admin and (viewer_group.strip().lstrip("/") in clean_groups)
                        role = "admin" if is_admin else ("viewer" if is_viewer else "none")
                    users.append({
                        "username": username,
                        "enabled": enabled,
                        "email": email,
                        "groups": user_groups,
                        "is_admin": is_admin,
                        "role": role,
                    })
            return {
                "users": users,
                "admin_group": admin_group,
                "viewer_group": viewer_group,
            }
        except Exception as e:
            return {
                "users": [],
                "admin_group": admin_group,
                "viewer_group": viewer_group,
                "error": str(e) or "Identity directory query failed",
            }


# --- Authoritative SSO & Fallback Transition Adapter ---
def run_sso_orchestration(
    supervisor: JobSupervisor,
    workspace_mgr: WorkspaceManager,
    target: str,  # "kafbat" | "grafana" | "perses" | "both" | "all"
    mode: str = "realm",
    context: Optional[OperationContext] = None,
    include_kafbat: Optional[bool] = None,
) -> Job:
    """
    Delegates SSO and emergency local fallback transitions to the authoritative CLI
    `krate auth transition --stdin --json` handler bound to an immutable OperationContext.
    Explicitly rejects `master` realm mode.
    """
    ctx = context or workspace_mgr.get_context()
    norm_target = (target or "both").strip().lower()
    norm_mode = (mode or "realm").strip().lower()
    if norm_mode == "master":
        raise ValueError("Master realm mode is not supported; use 'realm' (Krate Realm) or 'local' mode.")
    if norm_mode in ("krate", "sso", "oidc"):
        norm_mode = "realm"
    if norm_mode not in ("realm", "local"):
        raise ValueError(f"Unsupported auth transition mode {norm_mode!r}; supported modes are 'realm' and 'local'.")
    if norm_target not in ("kafbat", "grafana", "perses", "both", "all"):
        raise ValueError(
            f"Unsupported auth transition target {norm_target!r}; must be kafbat, grafana, perses, both, or all."
        )

    krate_bin, ws_path = ctx.cli_for_action("auth")
    payload: Dict[str, Any] = {
        "target": norm_target,
        "mode": norm_mode,
    }
    if include_kafbat is not None:
        payload["include_kafbat"] = bool(include_kafbat)
    elif norm_mode == "local" and norm_target in ("both", "all"):
        payload["include_kafbat"] = True

    _, sg_needed = check_docker_socket_permission()
    return supervisor.start_job(
        action=f"sso-orchestrate-{norm_target}-{norm_mode}",
        cmd=[krate_bin, "auth", "transition", "--stdin", "--json"],
        cwd=ws_path,
        stdin_data=json.dumps(payload) + "\n",
        is_mutation=True,
        use_sg_docker=sg_needed,
        context=ctx,
    )


# --- Acceptance & Static Verification Runner ---
def run_gates_verification(
    supervisor: JobSupervisor,
    workspace_mgr: WorkspaceManager,
    data_collector: Optional[StructuredDataCollector] = None,
    context: Optional[OperationContext] = None,
) -> Job:
    """
    Delegates verification to the authoritative CLI `krate verify --json` operation,
    persisting input-bound results in `<effective_dir>/auth/.verify-ledger.json`.
    """
    ctx = context or workspace_mgr.get_context()
    krate_bin, ws_path = ctx.cli_for_action("verify")
    sub_env = ctx.subprocess_env()
    if data_collector is not None:
        data_collector.reset_gates()

    job_id = str(uuid.uuid4())
    job = Job(job_id, "gates", is_mutation=False, context=ctx)
    supervisor.register_custom_job(job, is_mutation=False)

    def gates_worker():
        try:
            job.add_log("stdout", f"==> Running authoritative krate verify --json in {ws_path}...")
            res = subprocess.run(
                [krate_bin, "verify", "--json"],
                cwd=ws_path,
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=120,
            )
            out_str = (res.stdout or "").strip()
            if out_str:
                try:
                    payload = json.loads(out_str)
                    binding = payload.get("binding", {})
                    job.add_log(
                        "stdout",
                        f"  Binding: {binding.get('installation_id')} | candidate={str(binding.get('candidate'))[:12]} | rev={str(binding.get('config_revision'))[:12]}",
                    )
                    for chk in payload.get("checks", []):
                        st = str(chk.get("status", "not_run")).upper()
                        line = f"  [{st}] {chk.get('id')} ({chk.get('category')} / {chk.get('tool')}): {chk.get('detail')}"
                        if data_collector is not None and chk.get("legacy_id"):
                            data_collector.update_gate(
                                str(chk["legacy_id"]),
                                str(chk.get("status", "not_run")),
                                str(chk.get("detail", "")),
                            )
                        if chk.get("status") == "failed":
                            job.add_log("stderr", line)
                        else:
                            job.add_log("stdout", line)
                except ValueError:
                    for ln in out_str.splitlines():
                        job.add_log("stdout", ln)
            for err_ln in (res.stderr or "").splitlines():
                job.add_log("stderr", err_ln)
            job.finish(res.returncode)
        except Exception as ex:
            job.add_log("stderr", f"[Verification error: {ex}]")
            job.finish(-1)

    t = threading.Thread(target=gates_worker, daemon=True)
    t.start()
    return job


# --- Zero-CLI Remote SSH Bootstrapper ---
def validate_ssh_host(value: Any) -> str:
    """Validate SSH host or IP literal; reject empty, leading '-', whitespace, or unsafe characters."""
    if not isinstance(value, str):
        raise ValueError("SSH host must be a non-empty string")
    host = value.strip()
    if (
        not host
        or len(host) > 253
        or host.startswith("-")
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in host)
        or not re.fullmatch(r"[A-Za-z0-9._:-]+", host)
    ):
        raise ValueError("Invalid or unsafe SSH host name")
    return host


def validate_ssh_user(value: Any) -> str:
    """Validate SSH username; reject empty, leading '-', whitespace, or unsafe characters."""
    if not isinstance(value, str):
        raise ValueError("SSH user must be a non-empty string")
    user = value.strip()
    if (
        not user
        or len(user) > 64
        or user.startswith("-")
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in user)
        or not re.fullmatch(r"[A-Za-z0-9._-]+", user)
    ):
        raise ValueError("Invalid or unsafe SSH username")
    return user


def validate_ssh_port(value: Any) -> int:
    """Validate SSH TCP port number (1..65535)."""
    if isinstance(value, bool):
        raise ValueError("Invalid SSH port")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid SSH port") from exc
    if not 1 <= port <= 65535:
        raise ValueError("SSH port must be between 1 and 65535")
    return port


class RemoteSSHBootstrapper:
    def __init__(self) -> None:
        pass

    @staticmethod
    def verify_host(host: str, port: int = 22) -> dict:
        """
        Retrieves SSH host key and calculates fingerprint (TOFU - Trust On First Use).
        """
        valid_host = validate_ssh_host(host)
        valid_port = validate_ssh_port(port)
        try:
            res = subprocess.run(
                ["ssh-keyscan", "-p", str(valid_port), "--", valid_host],
                capture_output=True,
                text=True,
                timeout=10,
            )
            raw_keys = res.stdout.strip().split("\n")
            keys = [k for k in raw_keys if k and not k.startswith("#")]
            if not keys:
                return {
                    "ok": False,
                    "error": f"No host keys found for {valid_host}:{valid_port}. Is SSH running and reachable?",
                }

            best_key = keys[0]
            with tempfile.NamedTemporaryFile("w+", suffix=".pub") as tmp:
                tmp.write(best_key + "\n")
                tmp.flush()
                fp_res = subprocess.run(
                    ["ssh-keygen", "-l", "-f", tmp.name],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                fingerprint = fp_res.stdout.strip()

            key_parts = best_key.split()
            key_type = key_parts[1] if len(key_parts) > 1 else "unknown"

            return {
                "ok": True,
                "host": valid_host,
                "port": valid_port,
                "key_type": key_type,
                "fingerprint": fingerprint,
                "raw_key": best_key,
            }
        except Exception as ex:
            return {"ok": False, "error": str(ex)}

    @staticmethod
    def connect_and_bootstrap(
        supervisor: JobSupervisor,
        host: str,
        port: int,
        user: str,
        password: Optional[str],
        private_key: Optional[str],
        raw_key: str,
        fingerprint_confirmed: bool,
        command: str = "krate status",
    ) -> Job:
        """
        Connects via SSH using OpenSSH askpass helper and verified TOFU host key.
        """
        valid_host = validate_ssh_host(host)
        valid_user = validate_ssh_user(user)
        valid_port = validate_ssh_port(port)
        if not fingerprint_confirmed:
            raise ValueError("Host key fingerprint must be verified and confirmed (TOFU policy).")

        job_id = str(uuid.uuid4())
        job = Job(job_id, f"remote-ssh-{valid_host}", is_mutation=False)
        supervisor.register_custom_job(job, is_mutation=False)

        def worker():
            known_hosts_file = None
            askpass_file = None
            key_file = None
            try:
                kh_fd, known_hosts_file = tempfile.mkstemp(prefix="krate_kh_")
                with os.fdopen(kh_fd, "w") as f:
                    f.write(raw_key.strip() + "\n")

                env = os.environ.copy()
                if password:
                    ap_fd, askpass_file = tempfile.mkstemp(prefix="krate_ssh_askpass_")
                    with os.fdopen(ap_fd, "w") as f:
                        f.write('#!/bin/sh\nprintf "%s\\n" "$KRATE_SSH_ASKPASS_SECRET"\n')
                    os.chmod(askpass_file, 0o700)
                    env["SSH_ASKPASS"] = askpass_file
                    env["SSH_ASKPASS_REQUIRE"] = "force"
                    env["DISPLAY"] = "krate:0"
                    env["KRATE_SSH_ASKPASS_SECRET"] = password

                ssh_args = [
                    "ssh",
                    "-p",
                    str(valid_port),
                    "-o",
                    f"UserKnownHostsFile={known_hosts_file}",
                    "-o",
                    "StrictHostKeyChecking=yes",
                    "-o",
                    "BatchMode=no",
                    "-o",
                    "ConnectTimeout=10",
                ]

                if private_key:
                    pk_fd, key_file = tempfile.mkstemp(prefix="krate_pk_")
                    with os.fdopen(pk_fd, "w") as f:
                        f.write(private_key.strip() + "\n")
                    os.chmod(key_file, 0o600)
                    ssh_args.extend(["-i", key_file])

                ssh_args.extend(["--", f"{valid_user}@{valid_host}", command])

                job.add_log("stdout", f"==> Connecting to {valid_user}@{valid_host}:{valid_port} via SSH...")

                proc = subprocess.Popen(
                    ssh_args,
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                )
                job.process = proc

                if proc.stdout is not None:
                    for line in iter(proc.stdout.readline, ""):
                        job.add_log("stdout", line.rstrip("\r\n"))
                if proc.stderr is not None:
                    for line in iter(proc.stderr.readline, ""):
                        job.add_log("stderr", line.rstrip("\r\n"))

                rc = proc.wait()
                job.finish(rc)
                job.add_log("stdout", f"==> Remote connection finished with status {rc}")

            except Exception as e:
                job.add_log("stderr", f"[SSH error: {e}]")
                job.finish(-1)
            finally:
                for p in [known_hosts_file, askpass_file, key_file]:
                    if p and os.path.exists(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return job


# --- HTTP Server & REST API Handler ---
class KrateUIHandler(http.server.BaseHTTPRequestHandler):
    server_version = "KrateStudio/1.0"

    # Shared class objects injected by main() / KrateStudioServer
    session_store: SessionStore
    workspace_mgr: WorkspaceManager
    job_supervisor: JobSupervisor
    data_collector: StructuredDataCollector
    bootstrap_token: str
    static_dir: str = DEFAULT_STATIC_DIR

    def log_message(self, format, *args):
        # Suppress default stdout spam
        pass

    def _send_json(self, status_code: int, data: dict, headers: Optional[dict] = None) -> None:
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _get_cookie_session_id(self) -> Optional[str]:
        cookie_header = self.headers.get("Cookie")
        if not cookie_header:
            return None
        c = http.cookies.SimpleCookie()
        try:
            c.load(cookie_header)
            if SESSION_COOKIE_NAME in c:
                return c[SESSION_COOKIE_NAME].value
        except Exception:
            pass
        return None

    def _is_authenticated(self) -> bool:
        session_id = self._get_cookie_session_id()
        if not session_id:
            return False
        return self.session_store.validate_session(session_id)

    def _validate_host(self) -> bool:
        host_hdr = self.headers.get("Host", "")
        if not host_hdr:
            return True
        host_name = host_hdr.split(":")[0].strip().lower()
        allowed = {"127.0.0.1", "localhost", "::1"}
        server_ip = getattr(self.server, "server_address", ("127.0.0.1", 0))[0]
        if server_ip in ("127.0.0.1", "localhost", "::1"):
            return host_name in allowed
        if server_ip in ("0.0.0.0", "::"):
            return True
        allowed.add(server_ip.lower())
        return host_name in allowed

    def _validate_csrf(self) -> bool:
        session_id = self._get_cookie_session_id()
        csrf_hdr = self.headers.get(CSRF_HEADER_NAME)
        if not session_id or not csrf_hdr:
            return False
        return self.session_store.validate_csrf(session_id, csrf_hdr)

    def _read_json_body(self) -> dict:
        content_len = int(self.headers.get("Content-Length", 0))
        if content_len == 0:
            return {}
        raw = self.rfile.read(content_len)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as e:
            raise ValueError(f"Invalid JSON request body: {e}")

    # --- HTTP GET Routing ---
    # noinspection PyPep8Naming
    def do_GET(self):
        if not self._validate_host():
            self._send_json(421, {"error": "Invalid Host header (DNS rebinding protection)"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path == "/api/v1/health":
            self._send_json(200, {"status": "ok"})
            return

        # 1. Direct Bootstrap Token in URL query param: /?token=<token>
        if "token" in query:
            candidate = query["token"][0]
            if hmac.compare_digest(candidate, self.bootstrap_token):
                session_id, csrf_token = self.session_store.create_session()
                # Redirect to root without token in URL, set HttpOnly SameSite=Strict cookie
                self.send_response(302)
                self.send_header("Location", "/")
                cookie_val = f"{SESSION_COOKIE_NAME}={session_id}; Path=/; HttpOnly; SameSite=Strict"
                self.send_header("Set-Cookie", cookie_val)
                self.end_headers()
                return

        # 2. REST Read APIs & Authenticated SSE Log Streaming
        if path.startswith("/api/v1/"):
            if path == "/api/v1/auth/session":
                session_id = self._get_cookie_session_id()
                is_auth = bool(session_id and self.session_store and self.session_store.validate_session(session_id))
                csrf_token = self.session_store.get_csrf_token(session_id) if (is_auth and session_id and self.session_store) else None
                self._send_json(200, {"authenticated": is_auth, "csrf_token": csrf_token})
                return

            # Protected Read & Stream APIs
            if not self._is_authenticated():
                self._send_json(401, {"error": "Authentication required. Submit bootstrap token first."})
                return

            m_stream = re.match(r"^/api/v1/jobs/([a-zA-Z0-9_-]+)/stream$", path)
            if m_stream:
                job_id = m_stream.group(1)
                self._handle_sse_stream(job_id, query)
                return

            if path == "/api/v1/workspaces":
                workspaces = self.workspace_mgr.list_workspaces()
                active = self.workspace_mgr.get_info()
                mut_active, active_job_id = self.workspace_mgr.has_active_mutation()
                self._send_json(200, {
                    "active_workspace": active["path"],
                    "source_dir": active["source_dir"],
                    "install_dir": active["install_dir"],
                    "effective_dir": active["effective_dir"],
                    "installation_id": active["installation_id"],
                    "edition": active["edition"],
                    "variant": active["variant"],
                    "runtime_kind": active["runtime_kind"],
                    "is_package": active["is_package"],
                    "is_installed": active["is_installed"],
                    "krate_home": active["krate_home"],
                    "is_repo": active["is_repo"],
                    "config_revision": active["config_revision"],
                    "projects": active["projects"],
                    "mutation_active": mut_active,
                    "active_mutation_job_id": active_job_id,
                    "available_workspaces": workspaces,
                })
                return

            if path == "/api/v1/status":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_status(context=ctx)
                self._send_json(200, data)
                return

            if path == "/api/v1/doctor":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_doctor(context=ctx)
                self._send_json(200, data)
                return

            if path == "/api/v1/gates":
                data = self.data_collector.get_gates()
                self._send_json(200, data)
                return

            if path == "/api/v1/alerts":
                ctx = self.workspace_mgr.get_context()
                st = self.data_collector.get_status(context=ctx)
                self._send_json(200, st.get("alerts", {}))
                return

            if path == "/api/v1/config":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_config(context=ctx)
                self._send_json(200, data)
                return

            if path == "/api/v1/credentials":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_credentials(context=ctx)
                self._send_json(200, data)
                return

            if path == "/api/v1/host":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_host_info(context=ctx)
                self._send_json(200, data)
                return

            if path == "/api/v1/auth/discover":
                ctx = self.workspace_mgr.get_context()
                cfg = self.data_collector.get_config(context=ctx)
                env = cfg.get("env", {})
                base_url = (env.get("KEYCLOAK_PUBLIC_URL") or "https://localhost").rstrip("/")
                disc_url = f"{base_url}/realms/krate/.well-known/openid-configuration"
                self._send_json(200, {
                    "status": "ok",
                    "configured_issuer": f"{base_url}/realms/krate",
                    "discovery_url": disc_url,
                })
                return

            if path == "/api/v1/presets":
                ctx = self.workspace_mgr.get_context()
                host_info = self.data_collector.get_host_info(context=ctx)
                presets = [
                    {
                        "id": "standalone",
                        "name": "Standalone Developer",
                        "description": "Minimal developer / testing cluster. Local form authentication, zero Keycloak container overhead.",
                        "auth_mode": "local.yml",
                        "keycloak_enabled": False,
                    },
                    {
                        "id": "keycloak_local",
                        "name": "Enterprise with Local Keycloak",
                        "description": "Built-in Keycloak identity provider, local multi-user RBAC groups, TOTP MFA, self-contained.",
                        "auth_mode": "runtime.yml",
                        "keycloak_enabled": True,
                    },
                    {
                        "id": "ping_federate",
                        "name": "Enterprise with PingFederate SSO",
                        "description": "Corporate Single Sign-On brokered via PingFederate OIDC, AD group mapping, automated fail-open fallback.",
                        "auth_mode": "runtime.yml",
                        "keycloak_enabled": True,
                        "requires_idp": True,
                    },
                    {
                        "id": "epc_production",
                        "name": "EPC 2-Node Production Cluster",
                        "description": "2-node combined controller/broker cluster on RHEL 9 with host-bound filesystem storage (/data).",
                        "auth_mode": "runtime.yml",
                        "keycloak_enabled": True,
                        "edition": "epc",
                    },
                ]
                self._send_json(200, {"presets": presets, "host": host_info})
                return

            if path == "/api/v1/lag":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_lag(context=ctx)
                self._send_json(503 if "error" in data else 200, data)
                return

            if path == "/api/v1/kafka/auth":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_kafka_auth_status(context=ctx)
                self._send_json(503 if data.get("error") else 200, data)
                return

            if path == "/api/v1/kafka/security-alerts":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_kafka_security_alerts(context=ctx)
                self._send_json(503 if not data["complete"] else 200, data)
                return

            if path == "/api/v1/identity/users":
                ctx = self.workspace_mgr.get_context()
                data = self.data_collector.get_identity_users(context=ctx)
                self._send_json(503 if data.get("error") else 200, data)
                return

            if path == "/api/v1/jobs":
                jobs = self.job_supervisor.list_jobs()
                self._send_json(200, {"jobs": jobs})
                return

            m_job = re.match(r"^/api/v1/jobs/([a-zA-Z0-9_-]+)$", path)
            if m_job:
                job_id = m_job.group(1)
                job = self.job_supervisor.get_job(job_id)
                if not job:
                    self._send_json(404, {"error": f"Job {job_id} not found"})
                else:
                    self._send_json(200, job.to_dict())
                return

            self._send_json(404, {"error": f"Unknown API endpoint: {path}"})
            return

        # 4. Static Asset Serving
        self._serve_static(path)

    # --- HTTP POST Routing ---
    # noinspection PyPep8Naming
    def do_POST(self):
        if not self._validate_host():
            self._send_json(421, {"error": "Invalid Host header (DNS rebinding protection)"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # 1. Bootstrap Token Exchange: /api/v1/auth/bootstrap or /api/v1/auth/exchange
        if path in ("/api/v1/auth/bootstrap", "/api/v1/auth/exchange"):
            try:
                body = self._read_json_body()
                token = body.get("token", "").strip()
                if hmac.compare_digest(token, self.bootstrap_token):
                    session_id, csrf_token = self.session_store.create_session()
                    cookie_val = f"{SESSION_COOKIE_NAME}={session_id}; Path=/; HttpOnly; SameSite=Strict"
                    self._send_json(
                        200,
                        {"status": "ok", "authenticated": True, "csrf_token": csrf_token},
                        headers={"Set-Cookie": cookie_val},
                    )
                else:
                    self._send_json(403, {"error": "Invalid bootstrap token"})
            except Exception as e:
                self._send_json(400, {"error": str(e)})
            return

        # 2. Check Auth & CSRF for all subsequent mutations
        if not self._is_authenticated():
            self._send_json(401, {"error": "Unauthorized session"})
            return

        if not self._validate_csrf():
            self._send_json(403, {"error": "CSRF validation failed: missing or invalid X-Krate-CSRF header"})
            return

        # 3. Logout
        if path == "/api/v1/auth/logout":
            sid = self._get_cookie_session_id()
            if sid:
                self.session_store.revoke_session(sid)
            self._send_json(200, {"status": "logged_out"})
            return

        if path == "/api/v1/kafka/client/status":
            try:
                body = self._read_json_body()
                if set(body) != {"client_id"}:
                    raise ValueError("Choose only a Kafka client ID")
                client_id = validate_kafka_client_id(body["client_id"])
                ctx = self.workspace_mgr.get_context()
                _canonical_studio_workspace_id(ctx)
            except (ValueError, TypeError) as exc:
                self._send_json(400, {"error": str(exc)})
                return
            data = self.data_collector.get_kafka_client_status(client_id, context=ctx)
            self._send_json(200 if data["available"] else 503, data)
            return

        # 4. Switch Workspace
        if path == "/api/v1/workspaces/switch":
            try:
                body = self._read_json_body()
                target_ws = body.get("workspace")
                if not target_ws:
                    self._send_json(400, {"error": "Missing 'workspace' parameter"})
                    return
                active_mut, active_id = self.workspace_mgr.has_active_mutation()
                if active_mut:
                    self._send_json(
                        409,
                        {
                            "error": f"Cannot switch workspace while a mutation operation is active ({active_id})",
                            "status": "conflict",
                            "active_job_id": active_id,
                        },
                    )
                    return
                res = self.workspace_mgr.switch_workspace(target_ws)
                self._send_json(200, {"status": "ok", "workspace": res})
            except WorkspaceSwitchConflictError as ce:
                self._send_json(409, {"error": str(ce), "status": "conflict"})
            except Exception as ex:
                self._send_json(400, {"error": str(ex)})
            return

        # 5. Config plan / apply / draft / recover
        if path in (
            "/api/v1/config",
            "/api/v1/config/plan",
            "/api/v1/config/apply",
            "/api/v1/config/draft",
            "/api/v1/config/recover",
        ):
            try:
                body = self._read_json_body()
                if path.endswith("/plan"):
                    sub_op = "plan"
                elif path.endswith("/draft"):
                    sub_op = "draft"
                elif path.endswith("/recover"):
                    sub_op = "recover"
                else:
                    sub_op = str(body.get("operation") or "apply").strip().lower()

                if sub_op not in ("plan", "apply", "draft", "recover"):
                    self._send_json(400, {"error": f"Unsupported configuration operation: {sub_op}"})
                    return

                sync_slot_id: Optional[str] = None
                if sub_op in ("apply", "draft", "recover"):
                    acquired_slot, slot_or_holder = self.job_supervisor.acquire_sync_mutation(f"config-{sub_op}")
                    if not acquired_slot:
                        self._send_json(
                            409,
                            {
                                "error": f"Another mutation operation is active ({slot_or_holder}). Wait for it to finish.",
                                "status": "conflict",
                            },
                        )
                        return
                    sync_slot_id = slot_or_holder

                try:
                    op_ctx = self.workspace_mgr.get_context()
                    if sub_op == "recover":
                        rc, out = self.data_collector.run_config_operation("recover", context=op_ctx, timeout=900)
                        status_code = 200 if rc == 0 else 409
                        self._send_json(status_code, out)
                        return

                    target = body.get("target", ".env")
                    if target not in (".env", "monitoring/.env"):
                        self._send_json(400, {"error": f"Unsupported configuration target: {target}"})
                        return

                    req_payload: Dict[str, Any] = {
                        "target": target,
                        "expected_revision": body.get("expected_revision"),
                        "action": body.get("action", "save"),
                    }
                    if req_payload["action"] == "discard" and sub_op == "draft":
                        rc, out = self.data_collector.run_config_operation("draft", req_payload, context=op_ctx)
                        self._send_json(200 if rc == 0 else 400, out)
                        return

                    if "raw" in body and body.get("raw") is not None:
                        req_payload["mode"] = "raw"
                        req_payload["raw"] = str(body.get("raw"))
                    elif isinstance(body.get("entries"), dict):
                        req_payload["mode"] = "entries"
                        req_payload["entries"] = body["entries"]
                    elif body.get("key"):
                        req_payload["mode"] = "entries"
                        req_payload["entries"] = {str(body["key"]): "" if body.get("value") is None else str(body["value"])}
                    else:
                        self._send_json(400, {"error": "Missing 'key', 'entries', or 'raw' parameter"})
                        return

                    rc, out = self.data_collector.run_config_operation(sub_op, req_payload, context=op_ctx)
                    if rc == 0:
                        out.setdefault("status", "ok")
                        out.setdefault("target", target)
                        self._send_json(200, out)
                    else:
                        err_code = out.get("error_code")
                        st = out.get("state")
                        http_code = 409 if (err_code in ("stale_revision", "recovery_required") or st == "recovery_required") else 400
                        self._send_json(http_code, out)
                finally:
                    if sync_slot_id:
                        self.job_supervisor.release_mutation_job(sync_slot_id)
            except Exception as ex:
                self._send_json(400, {"error": str(ex)})
            return

        # 5b. Presets Apply: /api/v1/presets/apply
        if path == "/api/v1/presets/apply":
            sync_slot_id: Optional[str] = None
            try:
                body = self._read_json_body() or {}
                acquired_slot, slot_or_holder = self.job_supervisor.acquire_sync_mutation("presets-apply")
                if not acquired_slot:
                    self._send_json(
                        409,
                        {
                            "error": f"Another mutation operation is active ({slot_or_holder}). Wait for it to finish.",
                            "status": "conflict",
                        },
                    )
                    return
                sync_slot_id = slot_or_holder

                preset_id = body.get("preset_id", "standalone")
                expected_rev = body.get("expected_revision")
                raw_overrides = body.get("overrides")
                overrides: Dict[str, Any] = raw_overrides if isinstance(raw_overrides, dict) else {}
                op_ctx = self.workspace_mgr.get_context()
                expected_rev = expected_rev or op_ctx.config_revision
                existing_env = self.data_collector.get_config(context=op_ctx).get("env", {})
                if not isinstance(existing_env, dict):
                    existing_env = {}

                def existing_or_new(env_key: str, requested: Any = None) -> str:
                    if isinstance(requested, str) and requested:
                        return requested
                    current = existing_env.get(env_key)
                    if isinstance(current, str) and current and current != "REPLACE_ME":
                        return current
                    return secrets.token_urlsafe(24)

                host_info = self.data_collector.get_host_info(context=op_ctx)
                detected_fqdn = host_info.get("fqdn") or host_info.get("primary_ip") or "localhost"
                fqdn_val = str(overrides.get("fqdn") or existing_env.get("KAFKA_UI_FQDN") or detected_fqdn).strip() or "localhost"
                https_port = str(overrides.get("KAFKA_UI_HTTPS_PORT") or overrides.get("https_port") or "").strip()
                http_port = str(overrides.get("KAFKA_UI_HTTP_PORT") or overrides.get("http_port") or "").strip()
                effective_https_port = https_port or str(existing_env.get("KAFKA_UI_HTTPS_PORT") or "").strip()
                public_authority = (
                    f"{fqdn_val}:{effective_https_port}"
                    if effective_https_port and effective_https_port != "443"
                    else fqdn_val
                )
                public_url = f"https://{public_authority}/identity"

                # Define standard preset maps
                entries = {}
                if preset_id == "standalone":
                    entries = {
                        "KAFKA_UI_AUTH_CONFIG": "local.yml",
                        "KEYCLOAK_ENABLED": "false",
                        "IDP_WATCH_ENABLED": "false",
                        "KAFKA_UI_USER": overrides.get("kafka_ui_user", "admin"),
                        "KAFKA_UI_PASSWORD": existing_or_new("KAFKA_UI_PASSWORD", overrides.get("kafka_ui_password")),
                        "KAFKA_UI_FQDN": fqdn_val,
                    }
                elif preset_id in ("keycloak_local", "keycloak-local"):
                    entries = {
                        "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
                        "KEYCLOAK_ENABLED": "true",
                        "IDP_WATCH_ENABLED": "false",
                        "KEYCLOAK_PUBLIC_URL": public_url,
                        "KAFKA_UI_FQDN": fqdn_val,
                        "KAFKA_UI_PASSWORD": existing_or_new("KAFKA_UI_PASSWORD", overrides.get("kafka_ui_password")),
                        "KEYCLOAK_ADMIN_PASSWORD": existing_or_new("KEYCLOAK_ADMIN_PASSWORD", overrides.get("keycloak_admin_password")),
                        "KEYCLOAK_DB_PASSWORD": existing_or_new("KEYCLOAK_DB_PASSWORD", overrides.get("keycloak_db_password")),
                        "KEYCLOAK_KAFBAT_CLIENT_SECRET": existing_or_new("KEYCLOAK_KAFBAT_CLIENT_SECRET"),
                        "KEYCLOAK_CLI_CLIENT_SECRET": existing_or_new("KEYCLOAK_CLI_CLIENT_SECRET"),
                        "KEYCLOAK_IDP_WATCH_CLIENT_SECRET": existing_or_new("KEYCLOAK_IDP_WATCH_CLIENT_SECRET", overrides.get("keycloak_idp_watch_client_secret")),
                    }
                elif preset_id in ("ping_federate", "ping-federate"):
                    entries = {
                        "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
                        "KEYCLOAK_ENABLED": "true",
                        "KEYCLOAK_PUBLIC_URL": public_url,
                        "KAFKA_UI_FQDN": fqdn_val,
                        "IDP_WATCH_ENABLED": "true",
                        "KAFKA_UI_PASSWORD": existing_or_new("KAFKA_UI_PASSWORD", overrides.get("kafka_ui_password")),
                        "KEYCLOAK_ADMIN_PASSWORD": existing_or_new("KEYCLOAK_ADMIN_PASSWORD", overrides.get("keycloak_admin_password")),
                        "KEYCLOAK_DB_PASSWORD": existing_or_new("KEYCLOAK_DB_PASSWORD", overrides.get("keycloak_db_password")),
                        "KEYCLOAK_KAFBAT_CLIENT_SECRET": existing_or_new("KEYCLOAK_KAFBAT_CLIENT_SECRET"),
                        "KEYCLOAK_CLI_CLIENT_SECRET": existing_or_new("KEYCLOAK_CLI_CLIENT_SECRET"),
                        "KEYCLOAK_IDP_WATCH_CLIENT_SECRET": existing_or_new("KEYCLOAK_IDP_WATCH_CLIENT_SECRET", overrides.get("keycloak_idp_watch_client_secret")),
                    }
                    if overrides.get("ping_client_secret"):
                        entries["PING_KEYCLOAK_CLIENT_SECRET"] = overrides["ping_client_secret"]
                elif preset_id in ("epc_production", "epc"):
                    entries = {
                        "KAFKA_DATA_DIR": overrides.get("data_dir", "/data"),
                        "KAFKA_LOG_RETENTION_HOURS": "168",
                        "KAFKA_AUTO_CREATE_TOPICS_ENABLE": "false",
                        "KAFKA_UI_AUTH_CONFIG": "runtime.yml",
                        "KEYCLOAK_ENABLED": "true",
                        "KEYCLOAK_PUBLIC_URL": public_url,
                        "KAFKA_UI_FQDN": fqdn_val,
                        "KAFKA_UI_PASSWORD": existing_or_new("KAFKA_UI_PASSWORD", overrides.get("kafka_ui_password")),
                        "KEYCLOAK_ADMIN_PASSWORD": existing_or_new("KEYCLOAK_ADMIN_PASSWORD", overrides.get("keycloak_admin_password")),
                        "KEYCLOAK_DB_PASSWORD": existing_or_new("KEYCLOAK_DB_PASSWORD", overrides.get("keycloak_db_password")),
                        "KEYCLOAK_KAFBAT_CLIENT_SECRET": existing_or_new("KEYCLOAK_KAFBAT_CLIENT_SECRET"),
                        "KEYCLOAK_CLI_CLIENT_SECRET": existing_or_new("KEYCLOAK_CLI_CLIENT_SECRET"),
                        "KEYCLOAK_IDP_WATCH_CLIENT_SECRET": existing_or_new("KEYCLOAK_IDP_WATCH_CLIENT_SECRET", overrides.get("keycloak_idp_watch_client_secret")),
                    }
                    if overrides.get("data_fs_uuid"):
                        entries["KAFKA_DATA_FS_UUID"] = str(overrides["data_fs_uuid"]).strip()

                if https_port:
                    entries["KAFKA_UI_HTTPS_PORT"] = https_port
                if http_port:
                    entries["KAFKA_UI_HTTP_PORT"] = http_port

                # Presets accept only the fields exposed by this wizard. Other
                # configuration changes go through the configuration editor.
                allowed_direct_overrides = {
                    "KAFKA_UI_HTTPS_PORT", "KAFKA_UI_HTTP_PORT",
                    "KEYCLOAK_ADMIN_GROUP", "KEYCLOAK_VIEWER_GROUP",
                }
                for k, v in overrides.items():
                    if k.isupper() and isinstance(v, str):
                        if k not in allowed_direct_overrides:
                            self._send_json(400, {"state": "failed", "error": f"Unsupported preset override: {k}"})
                            return
                        entries[k] = v

                # The CLI owns artifact rendering, publication, and forward recovery
                # under the same filesystem lock as the .env update.
                preset_err, auth_preset = self._build_preset_auth_request(
                    preset_id, entries, overrides, op_ctx
                )
                if preset_err:
                    self._send_json(400, {"state": "failed", "error": preset_err})
                    return

                req_payload = {
                    "target": ".env",
                    "expected_revision": expected_rev,
                    "action": "save",
                    "mode": "entries",
                    "entries": entries,
                    "auth_preset": auth_preset,
                }
                rc, out = self.data_collector.run_config_operation("apply", req_payload, context=op_ctx, timeout=900)
                if rc != 0:
                    status_code = 409 if (out.get("error_code") in ("stale_revision", "recovery_required")
                                          or out.get("state") == "recovery_required") else 400
                    self._send_json(status_code, out)
                    return

                self._send_json(200, out)
            except Exception as ex:
                self._send_json(400, {"error": str(ex)})
            finally:
                if sync_slot_id:
                    self.job_supervisor.release_mutation_job(sync_slot_id)
            return

        # 5c. OIDC Discovery Proxy: /api/v1/auth/discover
        if path == "/api/v1/auth/discover":
            try:
                body = self._read_json_body() or {}
                raw_url = str(body.get("url") or body.get("issuer_url") or body.get("issuer") or "").strip()
                if not raw_url:
                    self._send_json(400, {"error": "Missing 'issuer_url' parameter"})
                    return
                parts = urllib.parse.urlsplit(raw_url)
                if parts.scheme not in ("http", "https"):
                    self._send_json(400, {"error": "URL scheme must be http or https"})
                    return
                host = parts.hostname or ""
                if not host or not re.fullmatch(r"^[a-zA-Z0-9.-]+$", host):
                    self._send_json(400, {"error": "Invalid or unsafe host name in URL"})
                    return
                # Disallow cloud metadata endpoints
                if host in ("169.254.169.254", "metadata.google.internal") or host.startswith("169.254."):
                    self._send_json(400, {"error": "Refusing prohibited metadata host"})
                    return
                if parts.username or parts.password or parts.query or parts.fragment:
                    self._send_json(400, {"error": "URL must not contain credentials, query, or fragment"})
                    return

                port = parts.port
                netloc = f"{host}:{port}" if port else host
                base_path = parts.path.rstrip("/")
                disc_path = (
                    base_path
                    if base_path.endswith("/.well-known/openid-configuration")
                    else f"{base_path}/.well-known/openid-configuration"
                )
                disc_url = urllib.parse.urlunsplit((parts.scheme, netloc, disc_path, "", ""))

                op_ctx = self.workspace_mgr.get_context()
                req = urllib.request.Request(disc_url, headers={"User-Agent": "KrateStudio/1.0", "Accept": "application/json"})
                ctx_ssl = self._build_discovery_ssl_context(op_ctx)

                with urllib.request.urlopen(req, context=ctx_ssl, timeout=8.0) as resp:
                    data = json.loads(resp.read().decode("utf-8"))

                self._send_json(200, {
                    "status": "ok",
                    "issuer": data.get("issuer"),
                    "authorization_endpoint": data.get("authorization_endpoint"),
                    "token_endpoint": data.get("token_endpoint"),
                    "jwks_uri": data.get("jwks_uri"),
                    "userinfo_endpoint": data.get("userinfo_endpoint"),
                    "end_session_endpoint": data.get("end_session_endpoint"),
                })
            except Exception as e:
                self._send_json(400, {"status": "error", "error": f"OIDC Discovery failed: {e}"})
            return

        # 6. Job Execution: /api/v1/jobs
        if path == "/api/v1/jobs":
            try:
                body = self._read_json_body()
                action = body.get("action")
                args = body.get("args", [])
                params = body.get("params", {})
                sudo_pwd = body.get("sudo_password")

                if not action:
                    self._send_json(400, {"error": "Missing 'action' parameter"})
                    return

                # Capture immutable OperationContext at operation creation
                op_ctx = self.workspace_mgr.get_context()
                ws_info = op_ctx.to_dict()
                effective_action = params.get("fix") if (action == "doctor_fix" and isinstance(params, dict)) else action
                krate_bin, ws_path = op_ctx.cli_for_action(str(effective_action or action))

                # Check if sudo password challenge is required before starting job
                needs_sudo, sudo_msg = check_sudo_challenge_needed(action, params, ws_info, sudo_pwd)
                if needs_sudo:
                    self._send_json(
                        403,
                        {
                            "error": "Root privileges required",
                            "needs_sudo": True,
                            "action": action,
                            "message": sudo_msg,
                        },
                    )
                    return

                if action == "gates":
                    job = run_gates_verification(
                        self.job_supervisor,
                        self.workspace_mgr,
                        self.data_collector,
                        context=op_ctx,
                    )
                    self._send_json(
                        202,
                        {
                            "job_id": job.id,
                            "action": action,
                            "status": job.status,
                            "is_mutation": False,
                            "context": ws_info,
                        },
                    )
                    return

                env_vars = {}
                stdin_data = None
                is_mutation = True
                cmd = [krate_bin]

                # Action mapping
                if action in ("start", "stop", "restart", "install", "health", "doctor", "credentials", "setup", "down", "status", "logs"):
                    cmd.append(action)
                    cmd.extend(args)
                    if action in ("health", "credentials", "status", "logs", "doctor"):
                        is_mutation = False

                elif action in ("auth_fallback", "sso_fallback") or (
                    action == "auth" and ("fallback" in args or params.get("fallback") or params.get("mode") == "local")
                ):
                    target_mon = str(params.get("target") or "all").strip().lower()
                    if target_mon == "both":
                        target_mon = "all"
                    cmd = [krate_bin, "auth", "transition", "--stdin", "--json"]
                    stdin_data = json.dumps({
                        "target": target_mon,
                        "mode": "local",
                        "include_kafbat": bool(params.get("include_kafbat", target_mon in ("kafbat", "both", "all"))),
                    }) + "\n"

                elif action in ("auth_transition", "sso_orchestrate"):
                    target_app = str(params.get("target") or "both").strip().lower()
                    mode_val = str(params.get("mode") or "realm").strip().lower()
                    if mode_val == "master":
                        self._send_json(400, {
                            "error": "Master realm mode is not supported; use 'realm' (Krate Realm) or 'local' mode.",
                            "error_code": "unsupported_mode",
                        })
                        return
                    cmd = [krate_bin, "auth", "transition", "--stdin", "--json"]
                    stdin_data = json.dumps({
                        "target": target_app,
                        "mode": mode_val,
                        "include_kafbat": bool(params.get("include_kafbat", target_app in ("kafbat", "all"))),
                    }) + "\n"

                elif action == "auth":
                    sub_args = list(args) if args else ["apply"]
                    if sub_args[0] not in ("configure", "apply", "transition"):
                        self._send_json(400, {"error": f"Unsupported auth subcommand: {sub_args[0]}"})
                        return
                    cmd.append("auth")
                    cmd.extend(sub_args)

                elif action in ("kafka_auth_enable", "kafka_auth_status", "kafka_auth_disable", "kafka_renew_tls"):
                    if args or params:
                        self._send_json(400, {"error": "Kafka security jobs do not accept extra arguments or parameters"})
                        return
                    kafka_commands = {
                        "kafka_auth_enable": ["kafka", "auth", "enable"],
                        "kafka_auth_status": ["kafka", "auth", "status"],
                        "kafka_auth_disable": ["kafka", "auth", "disable"],
                        "kafka_renew_tls": ["kafka", "renew-tls"],
                    }
                    cmd.extend(kafka_commands[action])
                    is_mutation = action != "kafka_auth_status"

                elif action == "kafka_client_register":
                    if args:
                        self._send_json(400, {"error": "Kafka client registration does not accept extra arguments"})
                        return
                    try:
                        client = validate_kafka_client_register_params(params, op_ctx)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    cmd.extend(["kafka", "client", "register", "--client-id", client["client_id"],
                                "--state", client["state_path"], "--topic", client["topic"]])
                    if client.get("group"):
                        cmd.extend(["--group", client["group"]])
                    cmd.extend(["--access", client["access"]])

                elif action in ("kafka_client_rotate", "kafka_client_recover_admin"):
                    if args or not isinstance(params, dict) or set(params) != {"client_id"}:
                        self._send_json(400, {"error": "Choose only a Kafka client ID"})
                        return
                    try:
                        state_path = validate_private_kafka_client_state(params["client_id"], op_ctx)
                    except ValueError as exc:
                        self._send_json(400, {"error": str(exc)})
                        return
                    preflight = self.data_collector.get_kafka_client_status(params["client_id"], context=op_ctx)
                    if not preflight.get("available"):
                        self._send_json(409, {"error": "Managed client identity or status could not be verified; no rotation or recovery was started."})
                        return
                    cmd.extend(["kafka", "client", "recover" if action == "kafka_client_recover_admin" else "rotate",
                                "--state", state_path])
                    if action == "kafka_client_recover_admin":
                        cmd.append("--admin")

                elif action.startswith("service_"):
                    sub = action.replace("service_", "", 1)
                    if sub not in ("start", "stop", "restart", "logs"):
                        self._send_json(400, {"error": f"Unsupported service subcommand: {sub}"})
                        return
                    proj_param = str(params.get("project") or "").strip()
                    svc_param = str(params.get("service") or (args[0] if args else "")).strip()
                    if not proj_param or not svc_param:
                        self._send_json(400, {"error": "Both 'project' and 'service' parameters are required"})
                        return
                    if _ops_helper is not None:
                        ws_dict = {
                            "source_dir": op_ctx.source_dir,
                            "effective_dir": op_ctx.effective_dir,
                            "installation_id": op_ctx.installation_id,
                            "monitoring_env_path": op_ctx.monitoring_env_path,
                            "projects": {
                                "cluster": op_ctx.cluster_project,
                                "monitoring": op_ctx.monitoring_project,
                            },
                        }
                        ok_svc, _, err_detail = _ops_helper.validate_service_operation(ws_dict, proj_param, svc_param)
                        if not ok_svc:
                            self._send_json(400, {"error": err_detail, "error_code": "invalid_service_target"})
                            return
                    cmd.extend(["service", sub, "--project", proj_param, "--service", svc_param])
                    if sub == "logs":
                        is_mutation = False
                        tail_n = str(params.get("tail") or 100)
                        cmd.extend(["--tail", tail_n])
                    else:
                        cmd.append("--json")

                elif action == "uninstall":
                    cmd.append("uninstall")
                    if params.get("purge"):
                        cmd.append("--purge")
                        cmd.append("--yes")
                        stdin_data = "yes\n"

                elif action in ("clear_cluster", "clear-cluster"):
                    cmd = [krate_bin, "clear-cluster", "--yes"]

                elif action in ("clear_images", "clear-images"):
                    cmd = [krate_bin, "clear-images", "--yes"]

                elif action == "gen-cert":
                    cmd.append("gen-cert")

                elif action == "docker-install":
                    cmd.append("docker-install")

                elif action == "load-images":
                    cmd.append("load-images")

                elif action.startswith("identity_"):
                    sub = action.replace("identity_", "", 1)
                    cmd.append("identity")

                    if sub == "up":
                        cmd.append("up")
                    elif sub == "down":
                        cmd.append("down")
                    elif sub == "status":
                        cmd.append("status")
                        is_mutation = False
                    elif sub == "recover_admin":
                        cmd.append("recover-admin")
                    elif sub == "users_add":
                        cmd.extend(["users", "add", params.get("username", "")])
                        if params.get("admin"):
                            cmd.append("--admin")
                        elif params.get("viewer"):
                            cmd.append("--viewer")
                        if params.get("email"):
                            cmd.extend(["--email", params.get("email")])
                    elif sub == "users_reset_password":
                        cmd.extend(["users", "reset-password", params.get("username", "")])
                    elif sub == "users_toggle":
                        act = "enable" if params.get("enable") else "disable"
                        cmd.extend(["users", act, params.get("username", "")])
                    elif sub == "rotate":
                        key = params.get("key", "")
                        val = params.get("value", "")
                        cmd.extend(["rotate", key, "--value"])
                        stdin_data = f"{val}\n"
                    elif sub == "backup":
                        file_path = (params.get("file") or "").strip()
                        passphrase = params.get("passphrase") or ""
                        if not file_path:
                            self._send_json(400, {"error": "Backup destination file path is required"})
                            return
                        if len(passphrase) < 8:
                            self._send_json(400, {"error": "Backup passphrase must be at least 8 characters"})
                            return
                        cmd.extend(["backup", file_path])
                        env_vars["KRATE_BACKUP_PASSPHRASE"] = passphrase
                    elif sub == "restore":
                        file_path = (params.get("file") or "").strip()
                        passphrase = params.get("passphrase") or ""
                        if not file_path:
                            self._send_json(400, {"error": "Restore source file path is required"})
                            return
                        if len(passphrase) < 8:
                            self._send_json(400, {"error": "Restore passphrase must be at least 8 characters"})
                            return
                        cmd.extend(["restore", file_path])
                        env_vars["KRATE_BACKUP_PASSPHRASE"] = passphrase
                    else:
                        cmd.append(sub)

                elif action.startswith("monitor_"):
                    sub = action.replace("monitor_", "", 1)
                    if sub == "restart":
                        cmd.extend(["monitor", "restart"])
                    elif sub in ("up", "down", "status", "logs", "reload", "ui", "realm"):
                        cmd.append("monitor")
                        cmd.append(sub)
                        cmd.extend(args)
                        if sub in ("status", "logs", "ui"):
                            is_mutation = False
                    else:
                        self._send_json(400, {"error": f"Unsupported monitor subcommand: {sub}"})
                        return

                elif action == "doctor_fix":
                    fix_id = params.get("fix")
                    if fix_id == "docker-install":
                        cmd.append("docker-install")
                    elif fix_id == "gen-cert":
                        cmd.append("gen-cert")
                    elif fix_id == "start":
                        cmd.append("start")
                    elif fix_id == "install":
                        cmd.append("install")
                    elif fix_id == "init-env":
                        cmd.append("setup")
                    elif fix_id == "load-images":
                        cmd.append("load-images")
                    elif fix_id == "start-docker":
                        cmd = ["sudo", "systemctl", "start", "docker"]
                    else:
                        self._send_json(400, {"error": f"Unknown fix action: {fix_id}"})
                        return
                else:
                    self._send_json(400, {"error": f"Unknown action: {action}"})
                    return

                direct_ok, sg_needed = check_docker_socket_permission()

                job = self.job_supervisor.start_job(
                    action=action,
                    cmd=cmd,
                    cwd=ws_path,
                    env_vars=env_vars,
                    stdin_data=stdin_data,
                    sudo_password=sudo_pwd,
                    is_mutation=is_mutation,
                    use_sg_docker=sg_needed,
                    context=op_ctx,
                )
                self._send_json(
                    202,
                    {
                        "job_id": job.id,
                        "action": action,
                        "status": job.status,
                        "is_mutation": is_mutation,
                        "context": ws_info,
                    },
                )

            except RuntimeError as re_err:
                self._send_json(409, {"error": str(re_err)})
            except Exception as ex:
                self._send_json(500, {"error": str(ex)})
            return

        # 7. SSO Orchestration: /api/v1/sso/orchestrate
        if path == "/api/v1/sso/orchestrate":
            try:
                body = self._read_json_body()
                target = body.get("target", "grafana")
                mode = body.get("mode", "realm")
                op_ctx = self.workspace_mgr.get_context()
                job = run_sso_orchestration(
                    self.job_supervisor,
                    self.workspace_mgr,
                    target,
                    mode,
                    context=op_ctx,
                    include_kafbat=body.get("include_kafbat"),
                )
                self._send_json(
                    202,
                    {
                        "job_id": job.id,
                        "action": job.action,
                        "status": job.status,
                        "is_mutation": True,
                        "context": op_ctx.to_dict(),
                    },
                )
            except ValueError as val_err:
                self._send_json(400, {"error": str(val_err), "error_code": "unsupported_mode"})
            except RuntimeError as re_err:
                self._send_json(409, {"error": str(re_err)})
            except Exception as ex:
                self._send_json(500, {"error": str(ex)})
            return

        # 8. Remote SSH Bootstrapper: /api/v1/remote/verify-host
        if path == "/api/v1/remote/verify-host":
            try:
                body = self._read_json_body()
                host = body.get("host")
                port = body.get("port", 22)
                if not host:
                    self._send_json(400, {"error": "Missing 'host' parameter"})
                    return
                res = RemoteSSHBootstrapper.verify_host(host, port)
                code = 200 if res.get("ok") else 400
                self._send_json(code, res)
            except ValueError as ve:
                self._send_json(400, {"ok": False, "error": str(ve)})
            except Exception as ex:
                self._send_json(500, {"error": str(ex)})
            return

        # 9. Remote SSH Connect: /api/v1/remote/connect
        if path == "/api/v1/remote/connect":
            try:
                body = self._read_json_body()
                host = body.get("host")
                port = body.get("port", 22)
                user = body.get("user", "root")
                password = body.get("password")
                priv_key = body.get("private_key")
                raw_key = body.get("raw_key", "")
                confirmed = bool(body.get("fingerprint_confirmed", False))
                cmd_to_run = body.get("command", "krate status")

                if not host:
                    self._send_json(400, {"error": "Missing 'host' parameter"})
                    return

                job = RemoteSSHBootstrapper.connect_and_bootstrap(
                    self.job_supervisor,
                    host,
                    port,
                    user,
                    password,
                    priv_key,
                    raw_key,
                    confirmed,
                    cmd_to_run,
                )
                self._send_json(202, {"job_id": job.id, "action": job.action, "status": job.status})
            except ValueError as ve:
                self._send_json(400, {"error": str(ve)})
            except Exception as ex:
                self._send_json(500, {"error": str(ex)})
            return

        self._send_json(404, {"error": f"Unknown POST endpoint: {path}"})

    @staticmethod
    def _build_discovery_ssl_context(
        op_ctx: Optional[OperationContext] = None,
    ) -> ssl.SSLContext:
        from idp_watch import load_truststore_certificates  # type: ignore[reportMissingImports]

        ctx_ssl = ssl.create_default_context()
        ctx_ssl.check_hostname = True
        ctx_ssl.verify_mode = ssl.CERT_REQUIRED

        ca_files: List[str] = []
        trust_dirs_seen: set = set()
        env_ca = os.environ.get("SSL_CERT_FILE", "").strip()
        if env_ca and os.path.isfile(env_ca) and env_ca not in ca_files:
            ca_files.append(env_ca)

        if op_ctx is not None:
            for base in (op_ctx.effective_dir, op_ctx.source_dir, op_ctx.working_dir):
                if not base or not os.path.isdir(base):
                    continue
                trust_dir = os.path.join(base, "auth", "keycloak", "truststores")
                if trust_dir not in trust_dirs_seen:
                    trust_dirs_seen.add(trust_dir)
                    load_truststore_certificates(ctx_ssl, trust_dir)
                server_crt = os.path.join(base, "certs", "server.crt")
                if os.path.isfile(server_crt) and server_crt not in ca_files:
                    ca_files.append(server_crt)

        for ca_path in ca_files:
            try:
                ctx_ssl.load_verify_locations(cafile=ca_path)
            except (ssl.SSLError, OSError):
                pass
        return ctx_ssl

    @staticmethod
    def _extract_installed_idp_site(
        effective_dir: Optional[str],
        env: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not effective_dir:
            return {}
        plan_path = os.path.join(effective_dir, "auth", "keycloak", "pingfederate-idp.json")
        if not os.path.isfile(plan_path):
            return {}
        try:
            with open(plan_path, "r", encoding="utf-8") as f:
                plan = json.load(f)
        except (OSError, ValueError):
            return {}
        if not isinstance(plan, dict):
            return {}

        env_map: Dict[str, str] = {}
        for src_name in (".env", ".env.template"):
            src_path = os.path.join(effective_dir, src_name)
            if os.path.isfile(src_path):
                try:
                    with open(src_path, "r", encoding="utf-8", errors="replace") as ef:
                        for raw_line in ef:
                            line = raw_line.strip()
                            if line and not line.startswith("#") and "=" in line:
                                k, v = line.split("=", 1)
                                env_map[k.strip()] = v.strip().strip("'\"")
                    break
                except OSError:
                    pass
        if isinstance(env, dict):
            for k, v in env.items():
                if v is not None:
                    env_map[str(k)] = str(v)

        realm_viewer = (env_map.get("KEYCLOAK_VIEWER_GROUP") or "KRATE_VIEWERS").strip() or "KRATE_VIEWERS"
        realm_admin = (env_map.get("KEYCLOAK_ADMIN_GROUP") or "KRATE_ADMINS").strip() or "KRATE_ADMINS"

        out: Dict[str, Any] = {}
        truststore = plan.get("truststore")
        if truststore in ("local", "system"):
            out["idp_truststore"] = truststore

        providers = plan.get("identityProviders")
        if isinstance(providers, list) and providers and isinstance(providers[0], dict):
            cfg = providers[0].get("config")
            if isinstance(cfg, dict):
                if cfg.get("issuer"):
                    out["issuer"] = str(cfg["issuer"])
                if cfg.get("clientId"):
                    out["client_id"] = str(cfg["clientId"])
                if cfg.get("authorizationUrl"):
                    out["authorization_url"] = str(cfg["authorizationUrl"])
                if cfg.get("tokenUrl"):
                    out["token_url"] = str(cfg["tokenUrl"])
                if cfg.get("userInfoUrl"):
                    out["userinfo_url"] = str(cfg["userInfoUrl"])
                if cfg.get("jwksUrl"):
                    out["jwks_url"] = str(cfg["jwksUrl"])
                if cfg.get("filteredByClaim") == "true" and cfg.get("claimFilterName") and cfg.get("claimFilterValue"):
                    out["mfa_claim_name"] = str(cfg["claimFilterName"])
                    out["mfa_claim_value"] = str(cfg["claimFilterValue"])

        if plan.get("mfa_not_asserted") is True:
            out["mfa_not_asserted"] = True

        mappers = plan.get("identityProviderMappers")
        if isinstance(mappers, list):
            parsed_claims: List[Tuple[str, str, str]] = []
            for mapper in mappers:
                if not isinstance(mapper, dict):
                    continue
                m_cfg = mapper.get("config")
                if not isinstance(m_cfg, dict):
                    continue
                target_group = str(m_cfg.get("group") or "").strip()
                raw_claims = m_cfg.get("claims")
                if not isinstance(raw_claims, str):
                    continue
                try:
                    claims_list = json.loads(raw_claims)
                except ValueError:
                    continue
                if isinstance(claims_list, list) and claims_list and isinstance(claims_list[0], dict):
                    c_key = str(claims_list[0].get("key") or "").strip()
                    c_val = str(claims_list[0].get("value") or "").strip()
                    if c_val:
                        parsed_claims.append((target_group, c_key, c_val))
                        if c_key and "groups_claim" not in out:
                            out["groups_claim"] = c_key
                        if target_group == "/" + realm_viewer:
                            out["viewer_group"] = c_val
                        elif target_group == "/" + realm_admin:
                            out["admin_group"] = c_val
            if "viewer_group" not in out and len(parsed_claims) >= 1:
                out["viewer_group"] = parsed_claims[0][2]
            if "admin_group" not in out and len(parsed_claims) >= 2:
                out["admin_group"] = parsed_claims[1][2]

        return out

    @staticmethod
    def _build_preset_auth_request(
        preset_id: str,
        entries: Dict[str, Any],
        overrides: Dict[str, Any],
        op_ctx: OperationContext,
    ) -> Tuple[Optional[str], Optional[dict]]:
        """Build a pure request; the locked CLI renders and publishes artifacts."""
        if not op_ctx.effective_dir:
            return "Package is not installed yet. Run 'krate install' before modifying configuration.", None

        modes = {
            "standalone": "standalone",
            "keycloak_local": "keycloak_local",
            "keycloak-local": "keycloak_local",
            "ping_federate": "ping_federate",
            "ping-federate": "ping_federate",
            "epc_production": "epc_production",
            "epc": "epc_production",
        }
        mode = modes.get(preset_id)
        if mode is None:
            return f"Unsupported authentication preset: {preset_id}", None
        if mode != "ping_federate":
            return None, {"mode": mode}

        installed_idp = KrateUIHandler._extract_installed_idp_site(op_ctx.effective_dir, entries)

        idp_issuer = str(overrides.get("idp_issuer") or installed_idp.get("issuer") or "").strip()
        if not idp_issuer:
            return "PingFederate preset requires an IdP Issuer URL (idp_issuer).", None

        claim_name = overrides.get("mfa_claim_name")
        claim_value = overrides.get("mfa_claim_value")
        mfa_not_asserted = overrides.get("mfa_not_asserted")
        if claim_name is None and claim_value is None and mfa_not_asserted is None and installed_idp:
            if installed_idp.get("mfa_claim_name") and installed_idp.get("mfa_claim_value"):
                claim_name = installed_idp["mfa_claim_name"]
                claim_value = installed_idp["mfa_claim_value"]
            elif installed_idp.get("mfa_not_asserted") is True:
                mfa_not_asserted = True
        claim_name_text = claim_name.strip() if isinstance(claim_name, str) else ""
        claim_value_text = claim_value.strip() if isinstance(claim_value, str) else ""
        has_name = bool(claim_name_text)
        has_value = bool(claim_value_text)
        if has_name != has_value:
            return "MFA claim name and value must be supplied together.", None
        if has_name and mfa_not_asserted is True:
            return "Choose either an MFA claim or MFA enforced at PingFederate.", None
        if not has_name and mfa_not_asserted is not True:
            return "Choose an explicit MFA stance: claim name and value, or MFA enforced at PingFederate.", None

        raw_truststore = (
            overrides.get("idp_truststore")
            if "idp_truststore" in overrides
            else overrides.get("truststore")
        )
        explicit_truststore = raw_truststore is not None and str(raw_truststore).strip() != ""
        truststore_val: Optional[str] = None
        if explicit_truststore:
            truststore_val = str(raw_truststore).strip().lower()
            if truststore_val not in ("local", "system"):
                return (
                    "idp_truststore must be local (CA file in auth/keycloak/truststores) or system (JVM default truststore).",
                    None,
                )
        elif installed_idp.get("idp_truststore") in ("local", "system"):
            truststore_val = installed_idp["idp_truststore"]

        raw_admin = overrides.get("idp_admin_group") or overrides.get("ad_admin_group") or overrides.get("admin_group")
        explicit_admin = isinstance(raw_admin, str) and bool(raw_admin.strip())
        if explicit_admin:
            admin_group_val = raw_admin.strip()
        elif installed_idp.get("admin_group"):
            admin_group_val = str(installed_idp["admin_group"])
        else:
            admin_group_val = str(entries.get("KEYCLOAK_ADMIN_GROUP") or "KRATE_ADMINS")

        raw_viewer = overrides.get("idp_viewer_group") or overrides.get("ad_viewer_group") or overrides.get("viewer_group")
        explicit_viewer = isinstance(raw_viewer, str) and bool(raw_viewer.strip())
        if explicit_viewer:
            viewer_group_val = raw_viewer.strip()
        elif installed_idp.get("viewer_group"):
            viewer_group_val = str(installed_idp["viewer_group"])
        else:
            viewer_group_val = str(entries.get("KEYCLOAK_VIEWER_GROUP") or "KRATE_VIEWERS")

        raw_groups_claim = overrides.get("groups_claim")
        explicit_groups_claim = isinstance(raw_groups_claim, str) and bool(raw_groups_claim.strip())
        if explicit_groups_claim:
            groups_claim_val = raw_groups_claim.strip()
        elif installed_idp.get("groups_claim"):
            groups_claim_val = str(installed_idp["groups_claim"])
        else:
            groups_claim_val = "groups"

        raw_pub = str(entries.get("KEYCLOAK_PUBLIC_URL") or "").strip().rstrip("/")
        root_pub = raw_pub[:-len("/identity")] if raw_pub.endswith("/identity") else raw_pub
        issuer_base = idp_issuer.rstrip("/")
        same_issuer = (
            bool(installed_idp.get("issuer"))
            and str(installed_idp["issuer"]).strip().rstrip("/") == issuer_base
        )
        site: Dict[str, Any] = {
            "issuer": idp_issuer,
            "public_url": root_pub,
            "client_id": (
                str(overrides.get("idp_client_id") or installed_idp.get("client_id") or "krate-keycloak").strip()
                or "krate-keycloak"
            ),
            "viewer_group": viewer_group_val,
            "admin_group": admin_group_val,
            "groups_claim": groups_claim_val,
            "scopes": ["openid", "profile", "email"],
            "authorization_url": str(
                overrides.get("authorization_url")
                or overrides.get("authorization_endpoint")
                or (installed_idp.get("authorization_url") if same_issuer else None)
                or f"{issuer_base}/as/authorization.oauth2"
            ),
            "token_url": str(
                overrides.get("token_url")
                or overrides.get("token_endpoint")
                or (installed_idp.get("token_url") if same_issuer else None)
                or f"{issuer_base}/as/token.oauth2"
            ),
            "userinfo_url": str(
                overrides.get("userinfo_url")
                or overrides.get("userinfo_endpoint")
                or (installed_idp.get("userinfo_url") if same_issuer else None)
                or f"{issuer_base}/idp/userinfo.openid"
            ),
            "jwks_url": str(
                overrides.get("jwks_url")
                or overrides.get("jwks_uri")
                or (installed_idp.get("jwks_url") if same_issuer else None)
                or f"{issuer_base}/pf/JWKS"
            ),
        }
        if explicit_admin:
            site["_explicit_admin_group"] = True
        if explicit_viewer:
            site["_explicit_viewer_group"] = True
        if explicit_groups_claim:
            site["_explicit_groups_claim"] = True
        if explicit_truststore:
            site["_explicit_truststore"] = True
        if truststore_val is not None:
            site["idp_truststore"] = truststore_val
        if has_name:
            site["mfa_claim_name"] = claim_name_text
            site["mfa_claim_value"] = claim_value_text
        else:
            site["mfa_not_asserted"] = True
        return None, {"mode": mode, "site": site}

    # --- SSE Streaming Handler ---
    def _handle_sse_stream(self, job_id: str, query: dict) -> None:
        if not self._is_authenticated():
            self._send_json(401, {"error": "Authentication required. Submit bootstrap token first."})
            return

        job = self.job_supervisor.get_job(job_id)
        if not job:
            self.send_response(404)
            self.end_headers()
            return

        last_id_hdr = self.headers.get("Last-Event-ID") or query.get("last_event_id", [None])[0]
        last_seq = 0
        if last_id_hdr:
            try:
                last_seq = int(last_id_hdr)
            except ValueError:
                pass

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        cached_entries = job.get_logs_since(last_seq)

        for entry in cached_entries:
            data = json.dumps(entry)
            msg = f"id: {entry['seq']}\ndata: {data}\n\n"
            try:
                self.wfile.write(msg.encode("utf-8"))
                self.wfile.flush()
                last_seq = max(last_seq, entry["seq"])
            except (BrokenPipeError, ConnectionResetError):
                return

        sub_queue = job.subscribe()
        try:
            while True:
                if not self._is_authenticated():
                    break
                try:
                    entry = sub_queue.get(timeout=0.5)
                    if entry["seq"] > last_seq:
                        data = json.dumps(entry)
                        msg = f"id: {entry['seq']}\ndata: {data}\n\n"
                        self.wfile.write(msg.encode("utf-8"))
                        self.wfile.flush()
                        last_seq = entry["seq"]
                except queue.Empty:
                    if job.status != "running":
                        done_payload = json.dumps({
                            "status": job.status,
                            "exit_code": job.exit_code,
                            "ephemeral": job.consume_ephemeral(),
                            "result": job.result,
                        })
                        done_msg = f"event: done\ndata: {done_payload}\n\n"
                        try:
                            self.wfile.write(done_msg.encode("utf-8"))
                            self.wfile.flush()
                        except Exception:
                            pass
                        break
                    try:
                        self.wfile.write(b": ping\n\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        break
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            job.unsubscribe(sub_queue)

    # --- Static File Serving Helper ---
    def _serve_static(self, req_path: str) -> None:
        rel_path = req_path.lstrip("/")
        if not rel_path or rel_path == "index.html":
            target_file = os.path.join(self.static_dir, "index.html")
        else:
            target_file = os.path.join(self.static_dir, rel_path)

        target_file = os.path.abspath(target_file)
        if not target_file.startswith(os.path.abspath(self.static_dir)):
            self.send_error(403, "Forbidden")
            return

        if not os.path.isfile(target_file):
            index_file = os.path.join(self.static_dir, "index.html")
            if os.path.isfile(index_file):
                target_file = index_file
            else:
                self.send_error(404, f"Static asset not found: {req_path}")
                return

        ext = os.path.splitext(target_file)[1].lower()
        mime_types = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".ico": "image/x-icon",
            ".woff2": "font/woff2",
            ".woff": "font/woff",
            ".ttf": "font/ttf",
        }
        content_type = mime_types.get(ext, "application/octet-stream")

        try:
            with open(target_file, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, f"Error reading file: {e}")


# --- Daemon Server Runner ---
def managed_runtime_dir() -> Path:
    """Accept only the service manager's private, operator-owned runtime directory."""
    path = Path(os.environ.get("RUNTIME_DIRECTORY", ""))
    if not path.is_absolute():
        raise ValueError("Managed mode requires systemd RUNTIME_DIRECTORY")
    try:
        info = path.lstat()
    except OSError:
        raise ValueError("Managed runtime directory is unavailable") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Managed runtime directory must be operator-owned and private (0700)")
    return path


def write_managed_access_url(runtime: Path, url: str) -> Path:
    """Publish a complete 0600 URL file, without following a replaced file or symlink."""
    path = runtime / "access-url"
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=runtime, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(url + "\n")
            handle.flush()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    return path


class KrateStudioServer:
    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        workspace_path: Optional[str] = None,
        static_dir: Optional[str] = None,
        bootstrap_token: Optional[str] = None,
        managed_runtime: Optional[Path] = None,
    ):
        self.host = host
        self.port = port
        self.managed_runtime = managed_runtime
        if managed_runtime is not None:
            self.bootstrap_token = secrets.token_urlsafe(32)
        else:
            self.bootstrap_token = bootstrap_token or os.environ.get(
                "KRATE_UI_BOOTSTRAP_TOKEN"
            ) or secrets.token_urlsafe(32)

        self.session_store = SessionStore()
        self.workspace_mgr = WorkspaceManager(workspace_path)
        self.job_supervisor = JobSupervisor(self.workspace_mgr)
        self.data_collector = StructuredDataCollector(self.workspace_mgr)
        self.static_dir = static_dir or DEFAULT_STATIC_DIR

        # Inject dependencies into handler class
        KrateUIHandler.session_store = self.session_store
        KrateUIHandler.workspace_mgr = self.workspace_mgr
        KrateUIHandler.job_supervisor = self.job_supervisor
        KrateUIHandler.data_collector = self.data_collector
        KrateUIHandler.bootstrap_token = self.bootstrap_token
        KrateUIHandler.static_dir = self.static_dir

        self.httpd = None

    def start(self, open_browser: bool = True) -> None:
        server_address = (self.host, self.port)
        self.httpd = http.server.ThreadingHTTPServer(server_address, KrateUIHandler)

        ws_info = self.workspace_mgr.get_info()
        url = f"http://{self.host}:{self.httpd.server_port}/?token={self.bootstrap_token}"

        access_file = None
        if self.managed_runtime is not None:
            try:
                access_file = write_managed_access_url(self.managed_runtime, url)
            except OSError:
                self.httpd.server_close()
                raise
            runtime_files = [access_file]
        else:
            # Foreground launchers retain their existing workspace token/URL files.
            token_file = Path(ws_info["path"]) / ".krate-ui-token"
            url_file = Path(ws_info["path"]) / ".krate-ui-url"
            runtime_files = [token_file, url_file]
            for path, value in [(token_file, self.bootstrap_token), (url_file, url)]:
                try:
                    path.write_text(value + "\n", encoding="utf-8")
                    path.chmod(0o600)
                except OSError:
                    pass

        print("=" * 72)
        print("  Krate Studio - Control Plane Daemon")
        print(f"  Active Workspace: {ws_info['path']} ({ws_info['variant']})")
        if access_file is not None:
            print(f"  Access URL file:  {access_file}")
        else:
            print(f"  Access URL:       {url}")
            print(f"  Bootstrap Token:  {self.bootstrap_token}")
        print("=" * 72)
        sys.stdout.flush()

        if open_browser and self.managed_runtime is None:
            try:
                threading.Thread(target=lambda: webbrowser.open(url), daemon=True).start()
            except Exception:
                pass

        try:
            self.httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down Krate Studio Daemon...")
        finally:
            for path in runtime_files:
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
            self.httpd.server_close()


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Krate Studio Backend Daemon")
    parser.add_argument("--host", default=os.environ.get("KRATE_UI_HOST", DEFAULT_HOST), help="Bind host")
    parser.add_argument("--port", type=int, default=int(os.environ.get("KRATE_UI_PORT", DEFAULT_PORT)), help="Bind port")
    parser.add_argument("--workspace", default=os.environ.get("KRATE_HOME"), help="Initial workspace path")
    parser.add_argument("--static-dir", default=DEFAULT_STATIC_DIR, help="Path to static web assets")
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically launch web browser")
    parser.add_argument("--token", default=None, help="Explicit bootstrap token")
    parser.add_argument("--managed", action="store_true",
                        help="Run from systemd on loopback; write the private Access URL to its runtime directory")

    args = parser.parse_args()
    runtime = None
    if args.managed:
        if args.host != DEFAULT_HOST:
            parser.error("Managed Studio requires the IPv4 loopback host 127.0.0.1")
        if args.token is not None:
            parser.error("Managed Studio does not accept an explicit bootstrap token")
        if os.geteuid() == 0:
            parser.error("Managed Studio must run as a non-root operator")
        if not args.workspace or not (Path(args.workspace) / "krate").is_file():
            parser.error("Managed Studio requires an explicit installed workspace")
        try:
            runtime = managed_runtime_dir()
        except ValueError as exc:
            parser.error(str(exc))

    server = KrateStudioServer(
        host=args.host,
        port=args.port,
        workspace_path=args.workspace,
        static_dir=args.static_dir,
        bootstrap_token=args.token,
        managed_runtime=runtime,
    )
    server.start(open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
