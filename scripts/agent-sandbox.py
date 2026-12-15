#!/usr/bin/env python3
import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

# --- PATH RESOLUTION (Symlink-Safe) ---
SCRIPT_DIR = Path(__file__).resolve().parent

# Add the project root to sys.path so we can do relative/package imports within plugins
PROJECT_ROOT = SCRIPT_DIR.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from plugins.base import version_tuple


# XDG Compliance with fallbacks for empty or unset variables.
# Validate that any explicitly set value is an absolute path to prevent an
# attacker (or misconfigured environment) from redirecting config/credential
# reads and writes to arbitrary locations.
def _validated_xdg(env_var, default):
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return default
    p = Path(raw)
    if not p.is_absolute():
        print(
            f"⚠️ Warning: {env_var}={raw!r} is not an absolute path — ignoring and using default."
        )
        return default
    return p


XDG_CONFIG_HOME = _validated_xdg("XDG_CONFIG_HOME", Path.home() / ".config")
XDG_DATA_HOME = _validated_xdg("XDG_DATA_HOME", Path.home() / ".local/share")

# --- RUNTIME PLUGIN DETECTION ---


def discover_plugins():
    plugins = {}
    plugins_dir = PROJECT_ROOT / "plugins"
    if not plugins_dir.exists():
        return plugins

    for path in plugins_dir.iterdir():
        if path.is_dir():
            plugin_file = path / "plugin.py"
            if plugin_file.exists():
                module_name = f"plugins.{path.name}.plugin"
                spec = importlib.util.spec_from_file_location(module_name, plugin_file)
                if spec and spec.loader:
                    module = importlib.util.module_from_spec(spec)
                    sys.modules[module_name] = module
                    try:
                        spec.loader.exec_module(module)
                        if hasattr(module, "Plugin"):
                            plugin_class = getattr(module, "Plugin")
                            plugin_instance = plugin_class()
                            plugins[plugin_instance.name] = plugin_instance
                    except Exception as e:
                        print(
                            f"⚠️ Warning: Failed to load plugin from {plugin_file}: {e}"
                        )
    return plugins


PLUGINS = discover_plugins()

# UID/GID of the 'developer' user baked into every plugin image
# (see plugins/*/Dockerfile.template). The host user is mapped onto this
# identity via --userns=keep-id:uid=...,gid=..., so host-owned bind mounts
# appear as owned by 'developer' inside the container and vice versa.
CONTAINER_UID = 1000
CONTAINER_GID = 1000
MIN_PODMAN_VERSION = (4, 3)
# ACP in a microVM needs passt networking, which rootless krun can only start
# from crun 1.31 on (crun#2283).
MIN_CRUN_VERSION_ACP_MICROVM = (1, 31)

# --- RESOLUTION UTILITIES ---


def find_template(work_dir, plugin_name):
    """Hierarchical resolution of the Dockerfile template."""
    possible_paths = [
        work_dir / f".{plugin_name}-sandbox" / "Dockerfile.template",
        XDG_CONFIG_HOME / f"{plugin_name}-sandbox" / "Dockerfile.template",
        XDG_CONFIG_HOME / "agent-sandbox" / f"{plugin_name}.template",
        XDG_CONFIG_HOME / "opencode-sandbox" / "Dockerfile.template",  # legacy fallback
        PROJECT_ROOT / "plugins" / plugin_name / "Dockerfile.template",
    ]
    for p in possible_paths:
        if p.exists():
            return p
    return None


# --- SIDECAR CONFIG TRUST MODEL ---
#
# Config can come from two classes of location:
#   * TRUSTED   — under the user's own ~/.config (only the user can write here).
#   * UNTRUSTED — inside the workspace directory.  A workspace can be a freshly
#                 cloned repo, so its config is attacker-controlled and is the
#                 very thing the sandbox is meant to contain.
#
# Keys are tiered by blast radius:
#   * SAFE_KEYS       — only affect what happens *inside* the disposable
#                       container (the image contents / in-container env).  A
#                       malicious value can at worst compromise the sandbox,
#                       which is already untrusted, so these are honored from
#                       the workspace file.  This preserves the core feature:
#                       a project declaring the packages / base image it needs.
#   * PRIVILEGED_KEYS — reach *out* of the sandbox and touch the host (bind
#                       mounts, host env forwarding, SSH-agent forwarding).
#                       From a trusted location they apply directly. From a
#                       workspace file they are honored only after explicit
#                       trust-on-first-use approval (see the trust store below);
#                       non-interactively they are denied unless --trust-workspace
#                       is given.
SAFE_KEYS = {"base_image", "install", "set_env", "microvm", "microvm_cpus", "microvm_ram_mib"}
PRIVILEGED_KEYS = {"mounts", "forward_env", "ssh_auth_sock", "ports"}

DEFAULT_CFG = {
    "base_image": "opensuse/tumbleweed:latest",
    "install": [],
    "mounts": [],
    "forward_env": [],
    "set_env": {},
    "ssh_auth_sock": False,
    "ports": [],
    "microvm": False,
    "microvm_cpus": None,
    "microvm_ram_mib": None,
}


def _trusted_config_paths(plugin_name):
    """Trusted sidecar locations under the user's own config dir.

    Ordered least-specific first so that more specific files applied later win
    (general config.json < plugin-specific files).
    """
    return [
        XDG_CONFIG_HOME / "agent-sandbox" / "config.json",
        XDG_CONFIG_HOME / f"{plugin_name}-sandbox" / "config.json",
        XDG_CONFIG_HOME / "agent-sandbox" / f"{plugin_name}.json",
    ]


def _workspace_config_path(work_dir, plugin_name):
    """The (untrusted) workspace sidecar location, first match wins."""
    possible = [
        work_dir / f".{plugin_name}-sandbox" / "config",
        work_dir / f".{plugin_name}-sandbox" / "config.json",
        work_dir / f".{plugin_name}-sandbox.json",
        work_dir / ".agent-sandbox.json",
    ]
    for p in possible:
        if p.exists():
            return p
    return None


def _read_json_config(path):
    """Read and JSON-parse a config file; raise SystemExit on failure."""
    try:
        with open(path, "r") as f:
            data = json.load(f)
        if not isinstance(data, dict):
            print(
                f"❌ Error: Invalid configuration {path} — top-level value must be an object."
            )
            sys.exit(1)
        return data
    except Exception as e:
        print(f"❌ Error: Failed to parse configuration {path}: {e}")
        sys.exit(1)


# --- WORKSPACE TRUST STORE (TOFU, per-item) ---
#
# Privileged keys (mounts/forward_env/ssh_auth_sock) reach the host. They are
# never honored from a workspace file *unless the user explicitly approves them*.
#
# Approval is trust-on-first-use at the granularity of an individual ITEM (each
# mount entry, each forward_env name, the ssh_auth_sock flag). The trust store
# maps a workspace config path to the set of approved item fingerprints:
#
#     { "/path/to/.agent-sandbox.json": ["<sha256>", "<sha256>", ...] }
#
# On each run we honor items already in the set, prompt only for NEW items, and
# prune the set to exactly the items present-and-approved this run. Consequences:
#   * Adding or changing an item prompts only for that item.
#   * Removing an item never prompts (it is a reduced privilege)…
#   * …but it drops that item from the store, so RE-introducing it later prompts
#     again — a revoked privilege cannot silently come back.


def _trust_store_path():
    return XDG_CONFIG_HOME / "agent-sandbox" / "trusted_workspaces.json"


def _privileged_subset(cfg):
    """The privileged-only view of a config."""
    return {k: cfg[k] for k in sorted(PRIVILEGED_KEYS) if k in cfg}


def _privileged_items(priv_subset):
    """Decompose a privileged subset into individual, independently-trustable items.

    Privileged keys are list-valued (``mounts``, ``forward_env``) or a single
    boolean (``ssh_auth_sock``). Each *element* is its own item so that adding,
    removing, or changing a single element only affects that element's trust.
    Duplicate elements (e.g. ``forward_env: ["A", "A"]``) naturally collapse to
    one fingerprint, which is correct: trusting "forward A" covers all of them.

    Precondition: ``priv_subset`` must already have passed
    ``_validate_sidecar_cfg`` (every mount is a dict with 'host'/'container',
    forward_env is a list of strings, etc.). This relies on that invariant and
    does not re-check shapes; do not call it with unvalidated config.

    Returns a list of (label, fingerprint) tuples in display order.
    """
    items = []

    def fp(kind, value):
        canonical = json.dumps([kind, value], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    for m in priv_subset.get("mounts", []):
        mode = " (read-only)" if m.get("readonly") else ""
        label = f"bind-mount host path '{m['host']}'  →  container '{m['container']}'{mode}"
        items.append((label, fp("mount", m)))

    for env in priv_subset.get("forward_env", []):
        label = f"forward host environment variable '{env}' into the container"
        items.append((label, fp("forward_env", env)))

    for p in priv_subset.get("ports", []):
        label = f"forward container port to host '{p}'"
        items.append((label, fp("port", p)))

    if priv_subset.get("ssh_auth_sock"):
        items.append(
            ("forward your SSH agent socket into the container", fp("ssh_auth_sock", True))
        )

    return items


def _trust_key(config_path):
    """Identity for an approval entry: the resolved workspace config file path."""
    return str(Path(config_path).resolve())


def _load_trust_store():
    p = _trust_store_path()
    if not p.exists():
        return {}
    try:
        with open(p, "r") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_trust_store(store):
    p = _trust_store_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    # Owner-only: the approval list reveals which configs were trusted.
    tmp = p.with_suffix(".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(store, indent=2))
    tmp.replace(p)
    try:
        p.chmod(0o600)
    except OSError:
        pass


def _load_approved_fingerprints(config_path):
    """The set of individually-approved item fingerprints for a config path."""
    entry = _load_trust_store().get(_trust_key(config_path))
    if isinstance(entry, list):
        return set(entry)
    return set()


def _store_approved_fingerprints(config_path, fingerprints):
    """Persist the approved item fingerprints for a config path (or drop the entry)."""
    store = _load_trust_store()
    key = _trust_key(config_path)
    if fingerprints:
        store[key] = sorted(fingerprints)
    else:
        store.pop(key, None)
    _save_trust_store(store)


def _forget_workspace_trust(config_path):
    store = _load_trust_store()
    if store.pop(_trust_key(config_path), None) is not None:
        _save_trust_store(store)
        return True
    return False


def _resolve_privileged_trust(
    config_path, priv_subset, trust_flag, debug=False, dry_run=False, interactive=True
):
    """Return the set of approved item fingerprints to honor for this config.

    Per-item trust-on-first-use:
      * Items whose fingerprint is already stored are honored without a prompt.
      * Only items NOT yet approved trigger a prompt (or are granted by
        --trust-workspace). Approving adds just those items to the store.
      * The stored set is pruned to exactly the items present-and-approved this
        run, so REMOVING an item revokes its approval and RE-ADDING it later
        re-prompts (a reduced privilege never re-prompts; a re-introduced one
        does).

    Under --dry-run nothing is persisted (preview must be side-effect-free):
    already-approved items are honored, not-yet-approved items are shown but
    treated as denied for the preview.

    Returns the set of fingerprints that should be honored this run.
    """
    items = _privileged_items(priv_subset)
    all_fps = {fp for _, fp in items}
    previously_approved = _load_approved_fingerprints(config_path)

    already = {fp for fp in all_fps if fp in previously_approved}
    new_items = [(label, fp) for (label, fp) in items if fp not in previously_approved]

    def _describe(item_list):
        return "\n".join(f"    • {label}" for label, _ in item_list)

    # Nothing new to approve: honor the already-approved items. Prune the store
    # to the currently-present approved set (drops removed items).
    if not new_items:
        if not dry_run:
            _store_approved_fingerprints(config_path, already)
        if debug and already:
            print(
                f"DEBUG: all requested privileged items previously approved for {config_path}"
            )
        return already

    requested = _describe(new_items)

    # --trust-workspace: grant the new items explicitly.
    if trust_flag:
        granted = already | {fp for _, fp in new_items}
        if dry_run:
            # Preview WITH the items honored (so the previewed command reflects
            # what --trust-workspace would do), but do not persist the approval.
            print(
                f"ℹ️  [dry-run] Would trust new workspace privileged item(s) "
                f"(per --trust-workspace):\n{requested}"
            )
            return granted
        _store_approved_fingerprints(config_path, granted)
        print(
            f"✅ Trusting new workspace privileged item(s) (per --trust-workspace):\n{requested}"
        )
        return granted

    # Dry-run, not pre-approved: show but do not prompt/persist.
    if dry_run:
        print(
            "ℹ️  [dry-run] Workspace requests host-level access not yet trusted; "
            "it would be prompted for on a real run. Showing command WITHOUT it:\n"
            f"{requested}"
        )
        return already

    # Interactive consent only if we actually have a terminal to ask at.
    # ACP mode passes interactive=False: stdin belongs to the protocol.
    if interactive and sys.stdin.isatty() and sys.stdout.isatty():
        print(
            "\n⚠️  This workspace's config requests NEW host-level access from inside the sandbox:\n"
            f"{requested}\n"
            f"   Source: {config_path}\n"
            "   These reach OUT of the sandbox to your host. Only approve if you trust this workspace."
        )
        try:
            answer = (
                input("   Trust this workspace and grant the above? [y/N]: ")
                .strip()
                .lower()
            )
        except (EOFError, KeyboardInterrupt):
            print("\n   No response — denying.")
            # Persist pruning of removed items even on denial of new ones.
            _store_approved_fingerprints(config_path, already)
            return already
        if answer in ("y", "yes"):
            granted = already | {fp for _, fp in new_items}
            _store_approved_fingerprints(config_path, granted)
            print("   Approved and remembered (will re-ask if the request changes).")
            return granted
        print("   Denied — new privileged items ignored for this run.")
        _store_approved_fingerprints(config_path, already)
        return already

    # Non-interactive and not explicitly trusted: deny the new items by default.
    labels = ", ".join(label for label, _ in new_items)
    print(
        f"⚠️  SECURITY: workspace config {config_path} requests new host-level access "
        f"({labels}) but no terminal is available to confirm. "
        f"Ignoring those item(s). Re-run interactively or pass --trust-workspace to approve."
    )
    if not dry_run:
        _store_approved_fingerprints(config_path, already)
    return already


def _filter_priv_subset_by_fingerprints(priv_subset, approved_fps):
    """Rebuild a privileged subset containing only individually-approved items.

    Built from the *current* config (preserving element order and duplicates),
    keeping only elements whose fingerprint is in ``approved_fps``.

    Precondition: ``priv_subset`` must already have passed
    ``_validate_sidecar_cfg`` (same shape invariant as ``_privileged_items``).
    """

    def fp(kind, value):
        canonical = json.dumps([kind, value], sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    result = {}

    mounts = [m for m in priv_subset.get("mounts", []) if fp("mount", m) in approved_fps]
    if mounts:
        result["mounts"] = mounts

    envs = [
        e for e in priv_subset.get("forward_env", []) if fp("forward_env", e) in approved_fps
    ]
    if envs:
        result["forward_env"] = envs

    ports = [
        p for p in priv_subset.get("ports", []) if fp("port", p) in approved_fps
    ]
    if ports:
        result["ports"] = ports

    if priv_subset.get("ssh_auth_sock") and fp("ssh_auth_sock", True) in approved_fps:
        result["ssh_auth_sock"] = True

    return result


def _merge_config(dest, src):
    """Perform a deep-ish merge of src into dest for specific config keys."""
    for k, v in src.items():
        if k in ("install", "mounts", "forward_env", "ports"):
            if k not in dest or not isinstance(dest[k], list):
                dest[k] = []
            if isinstance(v, list):
                for item in v:
                    if item not in dest[k]:
                        dest[k].append(item)
        elif k == "set_env":
            if k not in dest or not isinstance(dest[k], dict):
                dest[k] = {}
            if isinstance(v, dict):
                dest[k].update(v)
        else:
            # Flat keys like base_image, ssh_auth_sock are simply overwritten
            dest[k] = v


def load_sidecar_config(
    work_dir, plugin_name, debug=False, trust_flag=False, dry_run=False, interactive=True
):
    """Resolve sidecar configuration using the trust-tiered model.

    Layering (lowest precedence first):
      1. built-in defaults
      2. trusted config from ~/.config  (ALL keys honored)
      3. workspace config               (SAFE_KEYS honored; PRIVILEGED_KEYS only
                                          honored if the user approves them via
                                          trust-on-first-use)
    """
    # Deep copy the defaults so that modifying lists/dicts during merge
    # does not mutate the global DEFAULT_CFG.
    cfg = {
        "base_image": DEFAULT_CFG["base_image"],
        "install": list(DEFAULT_CFG["install"]),
        "mounts": list(DEFAULT_CFG["mounts"]),
        "forward_env": list(DEFAULT_CFG["forward_env"]),
        "set_env": dict(DEFAULT_CFG["set_env"]),
        "ssh_auth_sock": DEFAULT_CFG["ssh_auth_sock"],
        "ports": list(DEFAULT_CFG["ports"]),
        "microvm": DEFAULT_CFG["microvm"],
        "microvm_cpus": DEFAULT_CFG["microvm_cpus"],
        "microvm_ram_mib": DEFAULT_CFG["microvm_ram_mib"],
    }

    # 2. Trusted layer — user-owned, all keys allowed.
    for tp in _trusted_config_paths(plugin_name):
        if tp.exists():
            trusted = _read_json_config(tp)
            if trusted:
                try:
                    _validate_sidecar_cfg(trusted, allow_privileged=True)
                except ValueError as e:
                    print(f"❌ Error: Invalid trusted config in {tp}: {e}")
                    sys.exit(1)
                _merge_config(cfg, trusted)
                if debug:
                    print(f"📦 Loaded trusted config: {tp}")

    # 3. Workspace layer — untrusted.
    wp = _workspace_config_path(work_dir, plugin_name)
    if wp:
        workspace = _read_json_config(wp)
        if workspace:
            # Validate the whole workspace dict (type checks for all keys).
            try:
                _validate_sidecar_cfg(workspace, allow_privileged=True)
            except ValueError as e:
                print(f"❌ Error: Invalid workspace config in {wp}: {e}")
                sys.exit(1)

            unknown = sorted(
                k for k in workspace if k not in SAFE_KEYS and k not in PRIVILEGED_KEYS
            )
            if unknown and debug:
                print(
                    f"DEBUG: Ignoring unknown key(s) in workspace config: {', '.join(unknown)}"
                )

            # Safe keys: always honored.
            safe_subset = {k: v for k, v in workspace.items() if k in SAFE_KEYS}
            _merge_config(cfg, safe_subset)

            # Privileged keys: honored per-item, only for items the user has
            # approved (trust-on-first-use). _resolve_privileged_trust handles
            # prompting for new items, pruning removed ones, and persistence
            # (subject to --dry-run). We then merge in only the approved items.
            priv_subset = _privileged_subset(workspace)
            if priv_subset:
                approved_fps = _resolve_privileged_trust(
                    wp,
                    priv_subset,
                    trust_flag,
                    debug=debug,
                    dry_run=dry_run,
                    interactive=interactive,
                )
                honored = _filter_priv_subset_by_fingerprints(priv_subset, approved_fps)
                if honored:
                    _merge_config(cfg, honored)
            else:
                # No privileged keys currently requested. Drop any stored
                # approvals for this config so that re-introducing a privileged
                # item later forces a fresh prompt. (Persistence skipped under
                # --dry-run to keep previews side-effect-free.)
                if not dry_run:
                    _forget_workspace_trust(wp)


            if debug:
                print(f"📦 Loaded workspace config: {wp}")

    return cfg


def _validate_sidecar_cfg(cfg, allow_privileged=True):
    """Validate sidecar config values to prevent injection / type errors.

    Only keys actually present in ``cfg`` are validated, so this works for both
    a full trusted config and a safe-key-only workspace subset.

    ``allow_privileged`` is a defensive guard: when False, the presence of any
    PRIVILEGED_KEYS is itself an error (the caller should have stripped them).

    Raises ValueError with a human-readable message on any violation.
    """
    if not allow_privileged:
        present_priv = PRIVILEGED_KEYS & set(cfg)
        if present_priv:
            raise ValueError(
                f"privileged key(s) {', '.join(sorted(present_priv))} are not allowed here"
            )

    # NOTE on SAFE keys (base_image, install, set_env): these only affect the
    # disposable container, which is already untrusted, so we do NOT police
    # their *contents* for security. We only type-check them so the rest of the
    # script doesn't crash, plus one build-correctness guard on base_image
    # (it is interpolated unquoted into `FROM <base_image>`, so a newline there
    # would silently inject a broken Dockerfile instruction). Shell-injection in
    # `install` is already neutralized by shlex.quote() at render time.

    # base_image (SAFE): just needs to be a single-line string.
    if "base_image" in cfg:
        base_image = cfg["base_image"]
        if not isinstance(base_image, str):
            raise ValueError("'base_image' must be a string.")
        if "\n" in base_image or "\r" in base_image:
            raise ValueError("'base_image' must not contain newlines.")

    # install (SAFE): just needs to be a list of strings.
    if "install" in cfg:
        install = cfg["install"]
        if not isinstance(install, list) or not all(
            isinstance(p, str) for p in install
        ):
            raise ValueError("'install' must be a list of strings.")

    # set_env (SAFE): dict of string → string.
    if "set_env" in cfg:
        set_env = cfg["set_env"]
        if not isinstance(set_env, dict):
            raise ValueError("'set_env' must be an object.")
        for k, v in set_env.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("'set_env' keys and values must all be strings.")

    # mounts (PRIVILEGED): list of dicts with 'host' and 'container' keys.
    if "mounts" in cfg:
        mounts = cfg["mounts"]
        if not isinstance(mounts, list):
            raise ValueError("'mounts' must be a list.")
        for m in mounts:
            if not isinstance(m, dict):
                raise ValueError(
                    "Each entry in 'mounts' must be an object with 'host' and 'container' keys."
                )
            if "host" not in m or "container" not in m:
                raise ValueError("Each mount must have 'host' and 'container' keys.")
            if "readonly" in m and not isinstance(m["readonly"], bool):
                raise ValueError("'readonly' in a mount must be true or false.")

    # forward_env (PRIVILEGED): list of strings.
    if "forward_env" in cfg:
        forward_env = cfg["forward_env"]
        if not isinstance(forward_env, list) or not all(
            isinstance(e, str) for e in forward_env
        ):
            raise ValueError("'forward_env' must be a list of strings.")

    # ports (PRIVILEGED): list of strings (e.g. "8501:8501" or "8501")
    if "ports" in cfg:
        ports = cfg["ports"]
        if not isinstance(ports, list) or not all(isinstance(p, str) for p in ports):
            raise ValueError("'ports' must be a list of strings.")
        for p in ports:
            # Allow either "container_port" or "host_port:container_port"
            if not re.fullmatch(r"([0-9]+:[0-9]+|[0-9]+)", p):
                raise ValueError(f"Invalid port mapping format: {p!r}. Expected format: 'host_port:container_port' or 'container_port'.")
            parts = p.split(":")
            for part in parts:
                try:
                    port_val = int(part)
                except ValueError:
                    raise ValueError(f"Port value must be numeric in mapping: {p!r}")
                if port_val < 1 or port_val > 65535:
                    raise ValueError(f"Port value {port_val} out of range (1-65535) in mapping: {p!r}")

    # ssh_auth_sock (PRIVILEGED): boolean.
    if "ssh_auth_sock" in cfg:
        if not isinstance(cfg["ssh_auth_sock"], bool):
            raise ValueError("'ssh_auth_sock' must be a boolean.")

    # microvm (SAFE): boolean.
    if "microvm" in cfg and cfg["microvm"] is not None:
        if not isinstance(cfg["microvm"], bool):
            raise ValueError("'microvm' must be a boolean.")

    # microvm_cpus (SAFE): positive integer with reasonable upper bound.
    if "microvm_cpus" in cfg and cfg["microvm_cpus"] is not None:
        if not isinstance(cfg["microvm_cpus"], int) or cfg["microvm_cpus"] < 1:
            raise ValueError("'microvm_cpus' must be a positive integer.")
        if cfg["microvm_cpus"] > 64:
            raise ValueError("'microvm_cpus' must be <= 64 (requested: {})".format(cfg["microvm_cpus"]))
        if not cfg.get("microvm", False):
            raise ValueError("'microvm_cpus' can only be configured when 'microvm' is set to true.")

    # microvm_ram_mib (SAFE): positive integer with reasonable upper bound.
    if "microvm_ram_mib" in cfg and cfg["microvm_ram_mib"] is not None:
        if not isinstance(cfg["microvm_ram_mib"], int) or cfg["microvm_ram_mib"] < 128:
            raise ValueError("'microvm_ram_mib' must be an integer and at least 128 MiB.")
        if cfg["microvm_ram_mib"] > 65536:
            raise ValueError("'microvm_ram_mib' must be <= 65536 MiB (64 GB, requested: {} MiB)".format(cfg["microvm_ram_mib"]))
        if not cfg.get("microvm", False):
            raise ValueError("'microvm_ram_mib' can only be configured when 'microvm' is set to true.")


def _validate_container_path(path_str, source="sidecar"):
    """Validate and normalise a container-side mount destination.

    Requires an absolute path and returns its normalised form. Interior '..'
    segments in an absolute path are resolved by normalisation (they cannot
    escape '/', e.g. '/home/../etc' -> '/etc'), so the result is always a
    concrete absolute path. Relative paths and empty strings are rejected.
    """
    if not isinstance(path_str, str) or not path_str or not path_str.startswith("/"):
        raise ValueError(
            f"Container mount path from {source} must be an absolute path, got: {path_str!r}"
        )
    # Reject paths with null bytes (can bypass security checks in some contexts)
    if "\x00" in path_str:
        raise ValueError(
            f"Container mount path from {source} contains null byte: {path_str!r}"
        )
    normalised = os.path.normpath(path_str)
    # Ensure the normalized path is still absolute (defense in depth)
    if not normalised.startswith("/"):
        raise ValueError(
            f"Container mount path from {source} normalized to non-absolute path: {path_str!r} -> {normalised!r}"
        )
    return normalised


def _mount_arg(host_path, container_path, readonly=False):
    """Build the value of a podman '-v' flag for a sidecar mount."""
    spec = f"{host_path}:{container_path}"
    return f"{spec}:ro" if readonly else spec


def _looks_like_secret_env(name):
    """Heuristic: does this environment variable name look like a secret?

    forward_env now comes either from trusted config or from a workspace file
    the user has explicitly approved, so this is a secondary "did you really
    mean to?" sanity check, not the primary defense (that is the trust prompt).
    """
    upper = name.upper()
    needles = (
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "APIKEY",
        "API_KEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "AUTH",
    )
    return any(n in upper for n in needles)


def _warn_if_sensitive_host_mount(host_path, source="sidecar"):
    """Print a warning if a host path being bind-mounted is security-sensitive.

    Mounts come from trusted config, an explicit --include-dir, or a workspace
    file the user has approved via the trust prompt, so this is a secondary
    "are you sure?" sanity check rather than the primary defense.
    """
    try:
        resolved = Path(host_path).expanduser().resolve()
    except Exception:
        return
    home = Path.home().resolve()
    sensitive_names = {
        ".ssh",
        ".aws",
        ".gnupg",
        ".config",
        ".kube",
        ".docker",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".git-credentials",
    }
    is_sensitive = False
    reason = ""
    # Mounting the filesystem root or the entire home directory
    if resolved == Path(resolved.anchor):
        is_sensitive, reason = True, "the entire filesystem root"
    elif resolved == home:
        is_sensitive, reason = True, "your entire home directory"
    else:
        # Any path whose first component under $HOME is a known-sensitive dir
        try:
            rel_parts = resolved.relative_to(home).parts
            if rel_parts and rel_parts[0] in sensitive_names:
                is_sensitive, reason = True, f"a sensitive location (~/{rel_parts[0]})"
        except ValueError:
            pass  # not under home
    if is_sensitive:
        print(
            f"⚠️  SECURITY WARNING: {source} is bind-mounting {reason} "
            f"({resolved}) into the sandbox. Anything running inside the container "
            f"will have access to it. Only proceed if you trust this config."
        )


def _parse_podman_version(output):
    """Extract a version tuple such as (5, 2, 3) from `podman --version` output.

    Returns None if no dotted version number can be found.
    """
    match = re.search(r"(\d+(?:\.\d+)+)", output or "")
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _userns_flag():
    """Map the invoking host user onto the image's 'developer' user."""
    return f"--userns=keep-id:uid={CONTAINER_UID},gid={CONTAINER_GID}"


def doctor_check(template_path):
    """Verify the environment is sane."""
    try:
        result = subprocess.run(
            ["podman", "--version"], capture_output=True, text=True, check=True
        )
    except (subprocess.CalledProcessError, FileNotFoundError):
        print("❌ Error: 'podman' not found. Please install it first.")
        sys.exit(1)

    podman_version = _parse_podman_version(result.stdout)
    if podman_version is None:
        print(
            f"⚠️ Warning: Could not determine the Podman version from "
            f"{result.stdout.strip()!r}; continuing."
        )
    elif podman_version < MIN_PODMAN_VERSION:
        found = ".".join(str(p) for p in podman_version)
        required = ".".join(str(p) for p in MIN_PODMAN_VERSION)
        print(f"❌ Error: Podman {required} or newer is required (found {found}).")
        print("   It is needed to map your user onto the container's 'developer' user")
        print(f"   ({_userns_flag()}).")
        sys.exit(1)

    if os.geteuid() == 0:
        print("❌ Error: agent-sandbox must be run as a regular user (rootless Podman).")
        print("   --userns=keep-id is not supported when Podman runs as root.")
        sys.exit(1)

    if not template_path:
        print("❌ Error: Dockerfile.template not found in any resolved locations.")
        sys.exit(1)


def get_workspace_hash(path):
    """Generates a unique short hash based on the absolute path.

    Uses SHA-256 (truncated to 12 hex chars / 48 bits) instead of MD5.
    MD5 is cryptographically broken and its 8-char truncation left only
    32 bits of collision space — trivially exhaustible by birthday attack.
    """
    return hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:12]


def get_legacy_workspace_hash(path):
    """DEPRECATED: the pre-SHA-256 workspace hash (MD5, 8 chars).

    Only used to locate and migrate session data created before the switch to
    SHA-256.  Do not use for anything new.  Safe to remove once enough time has
    passed that no legacy ``ws-<md5>`` directories remain in the wild
    (target removal: a couple of releases after the SHA-256 switch).
    """
    return hashlib.md5(str(path.resolve()).encode()).hexdigest()[:8]


def _get_sane_microvm_defaults():
    """Dynamically calculate hardware-aware CPU and RAM allocations.

    - vCPUs: 50% of host's physical cores (minimum 1).
    - Memory: 20% of host's total physical RAM (minimum 1024 MiB).
    """
    import multiprocessing
    cpus = max(1, multiprocessing.cpu_count() // 2)
    try:
        pages = os.sysconf('SC_PHYS_PAGES')
        page_size = os.sysconf('SC_PAGE_SIZE')
        total_ram_mib = (pages * page_size) // (1024 * 1024)
        ram = max(1024, total_ram_mib // 5)
    except:
        ram = 2048  # Sane fallback if system conf is unavailable
    return cpus, ram


def _check_microvm_availability():
    """Verify KVM availability, host group permissions, and krun OCI support.

    Halts with a clean, distro-agnostic error on any missing capability.
    """
    kvm_path = Path("/dev/kvm")
    
    # 1. Verify CPU Hardware Virtualization (KVM) is enabled
    if not kvm_path.exists():
        print("❌ Error: Hardware-virtualized microVMs require KVM support.")
        print("   Please ensure CPU virtualization is enabled in your BIOS/UEFI,")
        print("   and that the KVM kernel module is loaded.")
        sys.exit(1)
        
    # 2. Verify host user permissions on KVM
    if not os.access(kvm_path, os.R_OK | os.W_OK):
        print("❌ Error: Permission denied reading/writing '/dev/kvm'.")
        print("   Please ensure your host user has read/write permissions to '/dev/kvm'.")
        print("   *(Note: You can inspect the required group ownership on your machine via: ls -la /dev/kvm)*")
        sys.exit(1)

    # 3. Verify krun OCI runtime configuration in Podman
    try:
        res = subprocess.run(
            ["podman", "info", "--format", "{{.Host.OCIRuntimes}}"],
            capture_output=True, text=True, check=True
        )
        runtimes = res.stdout.strip().lower()
        if "krun" not in runtimes:
            print("❌ Error: The 'krun' OCI runtime is not configured or available in Podman.")
            print("   Please install 'crun' with 'libkrun' support using your distribution's package manager.")
            sys.exit(1)
    except Exception:
        # Fallback binary check
        import shutil
        if not shutil.which("crun"):
            print("❌ Error: OCI runtime 'crun' binary was not found on your host.")
            print("   Please install 'crun' with 'libkrun' support using your distribution's package manager.")
            sys.exit(1)


def _apply_microvm_runtime(podman_cmd, cfg, args):
    """Enforce hardware-virtualized microVM runtime (krun) if requested.

    Appends '--runtime krun' and appropriate CPU/RAM annotations to podman_cmd.
    If hardware allocations are not explicitly specified in the sidecar, they
    default dynamically to host-aware sane values.

    Returns (is_microvm, cpus, ram) tuple.
    """
    is_microvm = args.microvm or cfg.get("microvm", False)
    if not is_microvm:
        return False, None, None

    # Gracefully verify host KVM and Podman krun capabilities before trying to start
    _check_microvm_availability()

    podman_cmd.extend(["--runtime", "krun"])
    default_cpus, default_ram = _get_sane_microvm_defaults()
    
    # Resolve CPU allocation (explicit override > dynamic host-aware default)
    cpus = cfg.get("microvm_cpus") or default_cpus
    podman_cmd.extend(["--annotation", f"krun.cpus={cpus}"])
    
    # Resolve RAM allocation (explicit override > dynamic host-aware default)
    ram = cfg.get("microvm_ram_mib") or default_ram
    podman_cmd.extend(["--annotation", f"krun.ram_mib={ram}"])
    
    return True, cpus, ram


def migrate_legacy_workspace_dir(xdg_data, work_dir):
    """Move a legacy MD5-named session dir to its SHA-256 name, if needed.

    Returns the path to the (current) SHA-256 meta dir. The image tag is not
    migrated, so the first run after an upgrade may rebuild the image once;
    session/state data under the meta dir is preserved.
    """
    new_dir = xdg_data / f"ws-{get_workspace_hash(work_dir)}"
    old_dir = xdg_data / f"ws-{get_legacy_workspace_hash(work_dir)}"

    if not old_dir.exists() or old_dir == new_dir:
        return new_dir

    # Consider the new dir "already migrated" only if it actually holds data.
    # A stale, empty new dir (e.g. left by a crashed earlier run) must not
    # cause us to silently strand the populated legacy dir.
    new_has_data = new_dir.exists() and any(new_dir.iterdir())
    if new_has_data:
        print(
            f"⚠️ Warning: Found legacy session dir {old_dir.name} but {new_dir.name} "
            f"already contains data; leaving the legacy dir in place (not merging). "
            f"You can remove {old_dir} manually if it is no longer needed."
        )
        return new_dir

    # If an empty new dir exists, drop it so rename can take the name.
    if new_dir.exists():
        try:
            new_dir.rmdir()  # only succeeds if empty — intentional
        except OSError as e:
            print(
                f"⚠️ Warning: Could not clear stale {new_dir.name} before migration: {e}"
            )
            return new_dir

    print(f"🔄 Upgrading workspace hash namespace: {old_dir.name} ➔ {new_dir.name}")
    try:
        old_dir.rename(new_dir)
    except Exception as e:
        print(f"⚠️ Warning: Failed to migrate legacy workspace meta directory: {e}")
    return new_dir


# --- SINGLE-INSTANCE WORKSPACE LOCK ---
#
# Two sandboxes for the same plugin + workspace would share one state directory
# (config, sessions, SQLite DB, ...). Tools such as OpenCode do coordinate
# through SQLite, but a second full instance is still risky (duplicate
# services/containers, concurrent first-start migrations, two writers on one
# session) and is never what the user wants by accident.
#
# We take an exclusive, non-blocking advisory lock on a per-workspace file for
# the lifetime of the process. flock() is released automatically by the kernel
# when the process exits (including SIGKILL), so there is no stale-lock cleanup
# and no PID-liveness probing. The lock file is intentionally never unlinked:
# removing it would let a second process lock a fresh inode and defeat the
# exclusion.
class WorkspaceLockBusy(RuntimeError):
    """Another sandbox currently holds this workspace's lock."""


def _workspace_lock_path(ws_meta_dir):
    return ws_meta_dir / ".sandbox.lock"


# Open handles of held workspace locks. Keeping a reference for the life of the
# process guarantees flock() is not released early by garbage collection.
_held_workspace_locks = []


def _acquire_workspace_lock(ws_meta_dir, mode="interactive"):
    """Acquire the exclusive workspace lock, or raise WorkspaceLockBusy.

    The returned file object must be kept alive for as long as the sandbox
    runs; closing it (or process exit) releases the lock.
    """
    path = _workspace_lock_path(ws_meta_dir)
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600)
    handle = os.fdopen(fd, "r+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.seek(0)
        holder = handle.read().strip()
        handle.close()
        raise WorkspaceLockBusy(holder) from None
    handle.seek(0)
    handle.truncate()
    handle.write(f"pid={os.getpid()}\nmode={mode}\nstarted={int(time.time())}\n")
    handle.flush()
    return handle


def _describe_lock_holder(raw):
    """Turn the lock file's key=value lines into a compact description."""
    parts = [line.strip() for line in (raw or "").splitlines() if line.strip()]
    return ", ".join(parts) if parts else "unknown process"


# --- ACP MODE ---
#
# `--acp` runs the plugin's Agent Client Protocol server so an editor can talk
# to it over the sandbox's stdin/stdout (newline-delimited JSON-RPC). That
# needs a raw, separate stream: podman runs with '-i' but never '-t' (a TTY
# merges stderr into stdout, echoes input and rewrites newlines), the command
# is exec'd directly without a shell or login profile, and everything the
# orchestrator itself prints goes to stderr.
#
# In a krun microVM two extra steps are needed (requires crun >= 1.31):
#   * passt networking (krun.use_passt=1). krun's default TSI networking cannot
#     reach listeners on ephemeral ports (libkrun#818), which is how
#     `opencode acp` starts its private server.
#   * Pipes around the agent. Without a TTY the guest's stdin/stdout are
#     virtio-console port devices, which `cat` reads fine but Bun-based agents
#     do not; `cat | agent | cat` hands the agent real pipes. Client EOF still
#     propagates: the first cat exits, the agent sees EOF and exits.
ACP_MICROVM_SCRIPT = (
    'set -o pipefail; cd "$1" || exit 1; shift; '
    'if [ "$(id -u)" -eq 0 ]; then '
    f'cat | setpriv --reuid={CONTAINER_UID} --regid={CONTAINER_GID} --init-groups "$@" | cat; '
    'else cat | "$@" | cat; fi'
)


def _acp_command(plugin, cmd_args):
    """Return the ACP argv for ``plugin``, or raise ValueError."""
    if not plugin.acp_cmd:
        raise ValueError(f"Plugin '{plugin.name}' does not support ACP mode.")
    if cmd_args:
        raise ValueError("ACP mode does not accept extra command arguments.")
    return list(plugin.acp_cmd)


def _acp_microvm_command(acp_argv, work_dir):
    """Wrap the ACP argv for a krun guest (see ACP_MICROVM_SCRIPT).

    krun ignores the image's USER on older crun/libkrun versions, so drop from
    root to the mapped container user when needed, like the interactive path.
    """
    return ["/bin/bash", "-c", ACP_MICROVM_SCRIPT, "agent-sandbox", str(work_dir), *acp_argv]


def _passt_available():
    # crun starts passt from this fixed path.
    return Path("/usr/bin/passt").exists()


def _parse_crun_version(output):
    """Extract crun's version tuple from `crun --version` output, or None.

    Normally the first line is "crun version 1.31". Builds made from a release
    tarball without git metadata print "crun version UNKNOWN" and put the
    release on the "commit:" line instead ("commit: 1.31"); a real git commit
    there is a hex hash and is ignored.
    """
    for pattern in (
        r"^crun version (\d+(?:\.\d+)+)\b",
        r"^commit: (\d+(?:\.\d+)+)\s*$",
    ):
        match = re.search(pattern, output or "", re.MULTILINE)
        if match:
            return tuple(int(part) for part in match.group(1).split("."))
    return None


def _krun_runtime_version():
    """Version of the crun binary podman uses for --runtime krun, or None.

    `krun` is a symlink to crun (package crun-krun), so either answers.
    """
    import shutil

    binary = shutil.which("krun") or shutil.which("crun")
    if not binary:
        return None
    try:
        result = subprocess.run(
            [binary, "--version"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return _parse_crun_version(result.stdout)


# --- MAIN ORCHESTRATOR ---


def main():
    if not PLUGINS:
        print("❌ Error: No plugins discovered inside the plugins/ directory.")
        sys.exit(1)

    # Auto-detect default plugin from executable/symlink name.
    # Fall back to the first discovered plugin rather than the hardcoded
    # string "opencode", which would cause a KeyError if the opencode plugin
    # failed to load.
    exec_name = Path(sys.argv[0]).name
    default_plugin = next(iter(PLUGINS))  # first available plugin
    for name in PLUGINS:
        if name in exec_name:
            default_plugin = name
            break

    parser = argparse.ArgumentParser(description="Agent Sandbox (Podman + openSUSE)")
    parser.add_argument(
        "--plugin",
        "-p",
        choices=list(PLUGINS.keys()),
        default=default_plugin,
        help="The sandbox plugin to launch",
    )
    parser.add_argument("--rebuild", action="store_true", help="Force image rebuild")
    parser.add_argument(
        "--dry-run", action="store_true", help="Show command without running"
    )
    parser.add_argument("--debug", action="store_true", help="Show debug information")
    parser.add_argument("--root", action="store_true", help="Run container as root")
    parser.add_argument("--microvm", action="store_true", help="Launch the container inside a hardware-virtualized krun MicroVM")
    parser.add_argument(
        "--acp",
        action="store_true",
        help="Run the plugin's Agent Client Protocol server on stdin/stdout (for editors such as Zed)",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Check for and install updates for the plugin",
    )
    parser.add_argument(
        "--include-dir",
        action="append",
        help="Include additional directory in /mnt (HostPath:ContainerPath or just HostPath)",
    )
    parser.add_argument(
        "--trust-workspace",
        action="store_true",
        help="Approve privileged keys (mounts/forward_env/ssh_auth_sock) in this workspace's config without prompting, and remember the approval",
    )
    parser.add_argument(
        "--forget-workspace-trust",
        action="store_true",
        help="Forget any remembered trust approval for this workspace's config, then exit",
    )
    parser.add_argument(
        "cmd_args",
        nargs=argparse.REMAINDER,
        help="Arguments to pass to the plugin tool",
    )
    args = parser.parse_args()

    plugin = PLUGINS[args.plugin]

    # ACP owns stdin/stdout. Validate early and send all of our own output to
    # stderr; child processes still inherit the real stdout.
    acp_target = None
    if args.acp:
        try:
            acp_target = _acp_command(plugin, args.cmd_args)
        except ValueError as e:
            print(f"❌ Error: {e}", file=sys.stderr)
            sys.exit(1)
        sys.stdout.flush()
        sys.stdout = sys.stderr

    # 1. Resolve Paths & Configuration
    work_dir = Path.cwd().resolve()

    # Handle --forget-workspace-trust early: clear any remembered approval for
    # this workspace's config and exit, without needing podman or a build.
    if args.forget_workspace_trust:
        wp = _workspace_config_path(work_dir, plugin.name)
        if wp and _forget_workspace_trust(wp):
            print(f"🗑️  Forgot workspace trust approval for: {wp}")
        else:
            print("ℹ️  No workspace trust approval was stored for this workspace.")
        sys.exit(0)

    # Resolve Dockerfile template
    template_path = find_template(work_dir, plugin.name)
    doctor_check(template_path)

    # Namespaces
    xdg_config = XDG_CONFIG_HOME / plugin.host_config_subdir
    xdg_data = XDG_DATA_HOME / plugin.host_data_subdir

    # Seamless migration of legacy (MD5-named) session data to the SHA-256
    # name. Preserves session/state under the meta dir; the image tag is not
    # migrated, so the first post-upgrade run may rebuild the image once.
    ws_meta_dir = migrate_legacy_workspace_dir(xdg_data, work_dir)
    ws_hash = get_workspace_hash(work_dir)
    ws_config_dir = ws_meta_dir / "config"

    # Pre-create host dirs with correct permissions
    ws_meta_dir.mkdir(parents=True, exist_ok=True)
    ws_config_dir.mkdir(parents=True, exist_ok=True)
    xdg_config.mkdir(parents=True, exist_ok=True)

    # Enforce one sandbox per plugin + workspace. The lock is held until this
    # process exits; the kernel releases it even on SIGKILL. --dry-run is a
    # preview and must not be blocked by it.
    if not args.dry_run:
        try:
            _held_workspace_locks.append(
                _acquire_workspace_lock(
                    ws_meta_dir, mode="acp" if args.acp else "interactive"
                )
            )
        except WorkspaceLockBusy as e:
            print(
                f"❌ Error: Another sandbox is already running for this workspace:\n"
                f"   {work_dir}\n"
                f"   Held by: {_describe_lock_holder(str(e))}\n"
                f"   Two sandboxes sharing one workspace state can corrupt it. "
                f"Stop the other sandbox and try again."
            )
            sys.exit(1)

    # Let the plugin dynamically initialize its own folders, files, and migrations
    plugin.initialize(ws_meta_dir, xdg_config)

    # Load sidecar configuration
    cfg = load_sidecar_config(
        work_dir,
        plugin.name,
        debug=args.debug,
        trust_flag=args.trust_workspace,
        dry_run=args.dry_run,
        interactive=not args.acp,
    )
    acp_microvm = args.acp and bool(args.microvm or cfg.get("microvm", False))
    if acp_microvm:
        required = ".".join(str(p) for p in MIN_CRUN_VERSION_ACP_MICROVM)
        crun_version = _krun_runtime_version()
        if crun_version is None:
            print(
                f"⚠️  Warning: could not determine the crun/krun version. ACP mode "
                f"in a microVM needs crun {required} or newer; older versions fail "
                f"with '... start passt'."
            )
        elif crun_version < MIN_CRUN_VERSION_ACP_MICROVM:
            found = ".".join(str(p) for p in crun_version)
            print(
                f"❌ Error: ACP mode in a microVM needs crun {required} or newer "
                f"(found {found}): older versions cannot start passt networking "
                f"under rootless krun (crun#2283). Update the 'crun' and "
                f"'crun-krun' packages, or run --acp without the microVM."
            )
            sys.exit(1)
        if not _passt_available():
            print(
                "❌ Error: ACP mode in a microVM needs passt networking, but "
                "/usr/bin/passt is missing. Install the 'passt' package."
            )
            sys.exit(1)
    template_content = template_path.read_text()

    # Render Dockerfile
    dockerfile_content = template_content.format(
        base_image=cfg.get("base_image", "opensuse/tumbleweed:latest"),
        extra_packages=" ".join(shlex.quote(p) for p in cfg.get("install", [])),
    )

    if args.dry_run or args.debug:
        print(f"--- RESOLVED TEMPLATE: {template_path.resolve()} ---")
        print(
            f"--- GENERATED DOCKERFILE ---\n{dockerfile_content}\n----------------------------"
        )

    # 2. Image Versioning — use SHA-256 (not MD5) with a 12-char prefix for
    # sufficient collision resistance (48 bits vs the original 32 bits).
    #
    # The image identity is derived ONLY from dockerfile_content, which already
    # bakes in the only image-relevant config (base_image + install). We must
    # NOT mix the rest of cfg into the hash: mounts/forward_env/set_env/
    # ssh_auth_sock are runtime `podman run` flags that never affect the built
    # image. Including them (as earlier versions did) made the tag flip whenever
    # a workspace's privileged keys were approved vs. denied, forcing pointless
    # rebuilds. Keying on dockerfile_content keeps the tag stable across trust
    # decisions.
    content_hash = hashlib.sha256(dockerfile_content.encode()).hexdigest()[:12]
    image_tag = f"localhost/{plugin.image_prefix}:{ws_hash}-{content_hash}"

    image_check = subprocess.run(
        ["podman", "images", "-q", image_tag], capture_output=True
    ).stdout

    tool_version = "latest"
    if args.update:
        if not image_check:
            print(f"ℹ️ Workspace image does not exist yet — building fresh which installs the latest version.")
            args.rebuild = True
        else:
            latest_v = plugin.get_latest_version(debug=args.debug)
            if not latest_v:
                print(f"⚠️ Skipping update: Could not fetch latest version info for {plugin.name}.")
            else:
                try:
                    # Build a minimal podman_cmd for version checking
                    temp_podman_cmd = [
                        "podman", "run", "-it", "--rm",
                        "--name", f"{plugin.container_prefix}-version-check",
                    ]
                    current_v = plugin.get_installed_version(temp_podman_cmd, image_tag)
                    if version_tuple(current_v) >= version_tuple(latest_v):
                        print(f"✅ {plugin.name} is already up to date (v{current_v}).")
                    else:
                        print(f"🔄 Upgrading {plugin.name}: v{current_v} -> v{latest_v}...")
                        tool_version = latest_v
                        args.rebuild = True
                except Exception as e:
                    print(f"⚠️ Warning: Could not verify versions: {e}. Rebuilding to ensure latest version.")
                    args.rebuild = True

    # Check if this is the first run for this workspace
    init_file = ws_meta_dir / ".initialized"
    is_first_run = not init_file.exists()

    if not image_check or args.rebuild:
        print(f"🔨 Building workspace image: {image_tag}")
        df_path = ws_meta_dir / "Dockerfile"
        df_path.write_text(dockerfile_content)
        
        # Reset first-run status on a new build or update so migrations can run/warn again
        if init_file.exists():
            try:
                init_file.unlink()
                is_first_run = True
            except OSError:
                pass

        # Identify previous compiled images for this specific project workspace (same ws_hash)
        # to prevent disk-space bloating from obsolete image layers
        workspace_image_pattern = f"localhost/{plugin.image_prefix}:{ws_hash}-*"
        try:
            old_images_res = subprocess.run(
                ["podman", "images", "--format", "{{.Repository}}:{{.Tag}}", workspace_image_pattern],
                capture_output=True, text=True
            )
            old_images = [
                img.strip() for line in old_images_res.stdout.splitlines()
                if (img := line.strip()) and img != image_tag
            ]
        except Exception:
            old_images = []

        try:
            # Use ws_meta_dir as the build context instead of CWD ('.').
            # CWD is the user's project workspace; passing it as context sends
            # potentially gigabytes of source files to the Podman build daemon
            # and could allow unintended COPY/ADD instructions to pick up
            # workspace files.  The generated Dockerfile lives in ws_meta_dir
            # and needs no files from outside it.
            # In ACP mode stdout is the protocol channel, so build output goes
            # to stderr.
            subprocess.run(
                [
                    "podman",
                    "build",
                    "-t",
                    image_tag,
                    "-f",
                    str(df_path),
                    "--build-arg",
                    f"TOOL_VERSION={tool_version}",
                    str(ws_meta_dir),
                ],
                check=True,
                stdout=sys.stderr if args.acp else None,
            )

            # Build succeeded! Clean up older workspace images to prevent disk clutter
            if old_images:
                if args.debug:
                    print(f"DEBUG: Pruning {len(old_images)} older workspace image(s): {', '.join(old_images)}")
                for old_img in old_images:
                    try:
                        subprocess.run(["podman", "rmi", old_img], capture_output=True)
                    except Exception:
                        pass
        except subprocess.CalledProcessError as e:
            print(f"❌ Error: 'podman build' failed for {image_tag}")
            sys.exit(e.returncode)

    # 3. Execute Sandbox Setup
    internal_home = "/home/developer"
    # Unique per-invocation suffix. A whole-second timestamp is NOT sufficient:
    # two sandboxes launched for the same workspace within the same second would
    # derive the identical container name and podman would refuse to start the
    # second ("container name ... is already in use"). Mix in high-resolution
    # time, the PID, and random bytes so concurrent launches never collide.
    run_id = f"{os.getpid():x}-{secrets.token_hex(4)}"
    container_name = f"{plugin.container_prefix}-{ws_hash}-{run_id}"
    # The hostname must also be unique per instance; otherwise two concurrent
    # containers for the same workspace share a hostname, which breaks tooling
    # that keys off it (and the private D-Bus "multi-instance" guard below).
    container_hostname = f"{plugin.container_prefix}-{ws_hash}-{run_id}"
    
    podman_cmd = [
        "podman",
        "run",
        # ACP: '-i' only (see ACP MODE above). In a container '--init' reaps
        # the agent's child processes and forwards signals to it; a krun guest
        # has its own init.
        *(
            ["-i"] if acp_microvm
            else ["-i", "--init"] if args.acp
            else ["-it"]
        ),
        "--rm",
        "--name",
        container_name,
        "--workdir",
        str(work_dir),
        # The workspace is mounted WITHOUT an SELinux relabel suffix (no ':z'/':Z').
        # Both suffixes rewrite the host path's type to 'container_file_t' *in place*
        # and that change persists after the container exits, permanently mutating
        # the user's source tree. ':Z' additionally assigns a private per-container
        # MCS category, which makes the directory inaccessible to any other
        # container. The workspace must stay usable by host tools (editors, git,
        # IDEs, and confined host services), so we leave its label untouched and
        # instead disable SELinux labeling for this container (see label=disable
        # below), which grants access without modifying anything on the host.
        "-v",
        f"{work_dir}:{work_dir}",
        _userns_flag(),
        # -- Hardening security configurations --
        "--tmpfs", "/tmp:rw,nosuid,size=1g",
        # "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        # Required for the unlabeled workspace mount above: under an enforcing
        # policy 'container_t' is not permitted to access 'user_home_t', so
        # without this the container could not read its own workspace. This trades
        # SELinux type enforcement for leaving the host filesystem pristine.
        # Containment still rests on the user namespace, no-new-privileges, the
        # pids limit, and the fact that only explicitly-approved paths are mounted.
        "--security-opt", "label=disable",
        "--hostname", container_hostname,
        "--pids-limit", "1024",
    ]

    # Configure hardware-virtualized microVM runtime (krun) if requested
    is_micro_enabled, micro_cpus, micro_ram = _apply_microvm_runtime(podman_cmd, cfg, args)
    if acp_microvm:
        # See ACP_MICROVM_SCRIPT: TSI cannot serve the agent's private server.
        podman_cmd.extend(["--annotation", "krun.use_passt=1"])

    # Dynamically mount isolated config and data directories only if defined by the plugin.
    # This prevents masking standard tool-compiled program directories inside the container
    # (such as Claude's compiled binary assets in ~/.local/share/claude).
    # No SELinux relabel suffix: see the label=disable rationale above. These are
    # host paths under XDG_DATA_HOME, and relabeling them would mutate the host
    # for no benefit now that labeling is disabled for the container.
    if plugin.internal_config_dir:
        podman_cmd.extend(["-v", f"{ws_config_dir}:{plugin.internal_config_dir}"])
    if plugin.internal_data_dir:
        podman_cmd.extend(["-v", f"{ws_meta_dir}:{plugin.internal_data_dir}"])

    # Let the plugin append its own configuration mounts
    plugin.mount_config(podman_cmd, ws_meta_dir, xdg_config, internal_home)

    # Add custom mounts from sidecar.
    #
    # No SELinux relabel suffix is used. User-supplied mounts are typically host
    # paths shared with the host and with other sandboxes (credential/config dirs
    # such as ~/.config/gcloud or ~/.aws). Both ':z' and ':Z' rewrite the host
    # path's type to 'container_file_t' *in place*, and that change persists after
    # the container exits — permanently mutating the user's home directory. ':Z'
    # is worse still: it assigns a private per-container MCS category, so a second
    # concurrent sandbox steals the label and the first fails with EACCES.
    # Labeling is disabled for this container (see label=disable above), so access
    # is granted without any relabel and the host filesystem is left untouched.
    for m in cfg.get("mounts", []):
        try:
            host_p = Path(m["host"]).expanduser().resolve()
            if not host_p.exists():
                raise ValueError(
                    f"Host path {m['host']!r} (resolved to {host_p}) does not exist. "
                    "Please verify the path or fix any typos in your config."
                )
            cont_p = _validate_container_path(m["container"], source="sidecar")
            _warn_if_sensitive_host_mount(host_p, source="sidecar config")
            podman_cmd.extend(["-v", _mount_arg(host_p, cont_p, m.get("readonly", False))])
        except (KeyError, ValueError) as e:
            print(f"❌ Error: Invalid mount configuration: {e}")
            sys.exit(1)

    # Forward generic environment variables declared in sidecar
    for env_var in cfg.get("forward_env", []):
        if env_var in os.environ:
            if _looks_like_secret_env(env_var):
                print(
                    f"⚠️  Note: forwarding host env var '{env_var}' (looks like a "
                    f"credential) into the sandbox."
                )
            podman_cmd.extend(["--env", f"{env_var}={os.environ[env_var]}"])
        elif args.debug:
            print(
                f"DEBUG: '{env_var}' requested in forward_env but not set on the host."
            )

    # Set static environment variables declared in sidecar
    for k, v in cfg.get("set_env", {}).items():
        podman_cmd.extend(["--env", f"{k}={v}"])

    # Add port mappings from sidecar (optional, specified in sidecar)
    for port_mapping in cfg.get("ports", []):
        podman_cmd.extend(["-p", port_mapping])

    # Secure SSH Agent Forwarding (optional, specified in sidecar).
    # No relabel suffix: this socket belongs to the ssh-agent running in the
    # user's host session. Relabeling it would persistently alter a live host
    # socket and could break SSH for the whole desktop session.
    if cfg.get("ssh_auth_sock", False):
        host_ssh_sock = os.environ.get("SSH_AUTH_SOCK")
        if host_ssh_sock and Path(host_ssh_sock).exists():
            container_ssh_sock = "/tmp/ssh-agent.sock"
            podman_cmd.extend(
                [
                    "-v",
                    f"{host_ssh_sock}:{container_ssh_sock}",
                    "--env",
                    f"SSH_AUTH_SOCK={container_ssh_sock}",
                ]
            )
        elif args.debug:
            print(
                "DEBUG: ssh_auth_sock enabled in config, but SSH_AUTH_SOCK is not set or valid on the host."
            )

    # Add extra directories from CLI. No relabel suffix, for the same reason as
    # the sidecar mounts above: relabeling would persistently mutate the host
    # path, and labeling is disabled for this container anyway.
    if args.include_dir:
        for inc in args.include_dir:
            if ":" in inc:
                h_p, c_p = inc.split(":", 1)
                h_p = Path(h_p).expanduser().resolve()
                try:
                    c_p = _validate_container_path(c_p, source="--include-dir")
                except ValueError as e:
                    print(f"❌ Error: {e}")
                    sys.exit(1)
                _warn_if_sensitive_host_mount(h_p, source="--include-dir")
                podman_cmd.extend(["-v", f"{h_p}:{c_p}"])
            else:
                h_p = Path(inc).expanduser().resolve()
                _warn_if_sensitive_host_mount(h_p, source="--include-dir")
                podman_cmd.extend(["-v", f"{h_p}:/mnt/{h_p.name}"])

    if args.root:
        podman_cmd.extend(["--user", "root"])

    # Normal Execution
    podman_cmd.append(image_tag)

    # Wrap target command in login shell (except in ACP mode, see below).
    # We bypass private D-Bus wrapping (dbus-run-session) inside hardware-virtualized
    # microVMs (krun) because the VM's guest OS already guarantees perfect isolation.
    # Standard container namespace runs continue to use the private D-Bus session
    # to prevent multi-instance conflicts.
    # shlex.quote() is applied to every argument unconditionally so that
    # shell metacharacters (backticks, $(), ;, &&, |, quotes …) cannot
    # break out of the argument boundary and execute on the host.
    target_cmd = args.cmd_args if args.cmd_args else plugin.default_cmd
    cmd_str = " ".join(shlex.quote(arg) for arg in target_cmd)

    if acp_target is not None and is_micro_enabled:
        wrapped_cmd = _acp_microvm_command(acp_target, work_dir)
    elif acp_target is not None:
        # ACP: exec the agent directly; a login shell could print to stdout.
        wrapped_cmd = acp_target
    elif is_micro_enabled:
        # Securely step down from root (UID 0) to 'developer' (CONTAINER_UID) inside the
        # MicroVM guest kernel before executing the target tool. This is a critical krun
        # security constraint: krun completely ignores the Dockerfile USER directive and
        # always boots as root natively. Because of the --userns=keep-id:uid=...,gid=...
        # mapping, this UID corresponds to the invoking host user, so files written to
        # the workspace are owned by that user on the host.
        # Use 'setpriv' to drop privileges while preserving the execution environment (including
        # the PTY) better than su/runuser. We then exec bash as a login shell to load the user's
        # profile and set up PATH correctly.
        # Newer crun/libkrun versions honor the container user (set by keep-id) and
        # boot the workload directly as CONTAINER_UID. In that case we are already
        # unprivileged and 'setpriv --init-groups' would fail with EPERM, so only
        # drop privileges when actually running as root.
        inner_cmd = f"cd {shlex.quote(str(work_dir))} && {cmd_str}"
        drop_script = (
            'if [ "$(id -u)" -eq 0 ]; then '
            f'exec setpriv --reuid={CONTAINER_UID} --regid={CONTAINER_GID} --init-groups '
            '/bin/bash --login -c "$1"; '
            'else exec /bin/bash --login -c "$1"; fi'
        )
        wrapped_cmd = ["/bin/sh", "-c", drop_script, "agent-sandbox", inner_cmd]
    else:
        wrapped_cmd = ["/bin/bash", "--login", "-c", cmd_str]
    podman_cmd.extend(wrapped_cmd)

    if args.dry_run:
        print(f"\n[DRY RUN] Command:\n{' '.join(podman_cmd)}\n")
    else:
        print(f"🚀 Sandbox Active | Plugin: {plugin.name} | Project: {work_dir.name} ({ws_hash})")
        if is_micro_enabled:
            print(f"   • Mode: Hardware-Isolated MicroVM (krun / KVM Virtualization)")
            print(f"   • Hardware: {micro_cpus} vCPUs | {micro_ram} MiB RAM (Dynamic Host-Aware Allocation)")
        else:
            print(f"   • Mode: Standard Container Namespace (Shared-Kernel Isolation)")
        print(f"   • Hostname: {container_hostname}")
        print(f"   • Hardening: No-New-Privs, PID-Limit (1024), Tmpfs /tmp (1g)")
        print("")

        if is_first_run and plugin.first_run_message:
            print(plugin.first_run_message)
            try:
                init_file.touch(exist_ok=True)
            except OSError:
                pass
        if args.debug:
            print(f"DEBUG: podman_cmd={' '.join(podman_cmd)}")
        result = subprocess.run(podman_cmd)
        # ACP clients use the exit status to detect a failed agent.
        if args.acp:
            sys.exit(result.returncode)


if __name__ == "__main__":
    main()
