# Agent Sandbox Manager (`agent-sandbox`)

A pluggable, distro-agnostic manager for **Rootless Podman** designed to provide isolated, project-specific development environments for various AI coding assistants (like **OpenCode**, **Aider**, and **Claude Code**).

By utilizing a class-based runtime plugin system and dynamic, hierarchical template resolution, `agent-sandbox` keeps workspace state, configuration, and cache isolated per project, while sharing global tool settings (and, for providers that support it, credentials passed through the environment or mounted from the host). See [OpenCode Credentials](#-opencode-credentials) for how OpenCode logins are stored. See [SELinux Labeling & Isolation Boundary](#-selinux-labeling--isolation-boundary) for the precise scope of that isolation.

---

## 🗺️ Table of Contents
* [🚀 Key Features](#-key-features)
* [🔐 SELinux Labeling & Isolation Boundary](#-selinux-labeling--isolation-boundary)
* [📦 Installation & Symlink Setups](#-installation--symlink-setups)
* [🔑 OpenCode Credentials](#-opencode-credentials)
* [🐚 Basic Usage & CLI Examples](#-basic-usage--cli-examples)
* [🚦 One Sandbox per Workspace](#-one-sandbox-per-workspace)
* [🔌 ACP Mode (Editor Integration)](#-acp-mode-editor-integration)
* [🐚 Custom Commands & Shell Access](#-custom-commands--shell-access)
* [📖 Deep-Dive Documentation](#-deep-dive-documentation)

---

## 🚀 Key Features

* **Multi-Plugin Support:** Switch between different AI coding tools (`opencode`, `aider`, `claude`) seamlessly.
* **Single Instance per Workspace:** A per-plugin workspace lock stops a second sandbox from sharing (and corrupting) one state directory.
* **Symlink-Safe Auto-Detection:** Dynamically executes the correct plugin when symlinked to your `PATH` (e.g. calling `aider-sandbox` runs Aider, `claude-sandbox` runs Claude).
* **Workspace Isolation:** Project session logs, metadata, and caches are completely isolated per directory.
* **Private D-Bus & Runtime Sessions:** Prevents multi-instance collisions (such as JS `GType` errors) by wrapping standard container executions in private D-Bus and runtime sessions.
* **Targeted Image Pruning:** Automatically identifies and prunes older workspace-specific image layers upon successful tool upgrades to keep your host disk completely clean.
* **Non-Invasive Mounts:** Never rewrites SELinux labels on your host. Your workspace stays fully usable by host tools (editors, IDEs, `git`) while sandboxes are running.

---

## 🔐 SELinux Labeling & Isolation Boundary

`agent-sandbox` mounts every host path **without** an SELinux relabel suffix (`:z` / `:Z`) and instead runs containers with `--security-opt label=disable`.

**Why.** Both `:z` and `:Z` rewrite the host path's SELinux type to `container_file_t` **in place**, and that change *persists after the container exits* — permanently mutating your source tree and home directory. `:Z` is worse still: it assigns a private, per-container MCS category, so a second sandbox started concurrently steals the label and the first one fails with `EACCES`. This previously broke shared credential directories (e.g. `~/.config/gcloud`) for the host *and* for every other sandbox.

**What actually provides isolation.** The filesystem boundary is the **mount namespace**, not SELinux: a container can only see its own image plus the paths explicitly mounted into it. Combined with rootless Podman and `--userns=keep-id:uid=1000,gid=1000`, your host user is mapped onto the container's `developer` user (UID 1000), so the container runs with your own unprivileged identity and files it creates in mounted paths are owned by you on the host — regardless of your host UID. An escape yields your privileges — not root. Access to host paths is further gated by the [trust model](docs/TRUST_MODEL.md), which requires explicit approval for privileged mounts.

**What this trades away.** With labeling disabled, SELinux no longer provides a *second* barrier if the mount namespace is escaped (via a kernel or runtime vulnerability, or a leaked file descriptor). Under `container_t` confinement such a process still could not read `user_home_t` files; now it could reach anything your user can. Containers also no longer receive MCS-based isolation from one another.

> [!IMPORTANT]
> This is a deliberate trade-off: SELinux never protected against the primary threat here — an agent misusing the access it was *deliberately granted* (your workspace and any mounted credentials). It only guarded against sandbox escape.
>
> **If you are running genuinely untrusted or hostile code, use `--microvm`.** That provides a hardware-enforced KVM boundary and is unaffected by container SELinux labeling. See [MicroVMs](docs/MICROVM.md).

### Repairing labels from earlier versions

Versions that used `:Z` left host paths permanently relabeled. To restore them:

```bash
restorecon -R -v ~/my-project          # any previously sandboxed workspace
restorecon -R -v ~/.config/gcloud      # and any mounted credential/config dirs

# Verify: expect user_home_t / config_home_t, with no container_file_t
# and no :cNNN,cMMM category suffix.
ls -ldZ ~/my-project ~/.config/gcloud
```


---

## 📦 Installation & Symlink Setups

0.  **Requirements:** rootless **Podman 4.3 or newer** (older versions cannot map your user onto the container's `developer` user), run as a regular, non-root user.

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/bzeller/agent-sandbox.git ~/workspace/agent-sandbox
    ```

2.  **Make the script executable:**
    ```bash
    chmod +x ~/workspace/agent-sandbox/scripts/agent-sandbox.py
    ```

3.  **Setup Symlinks for Auto-Detection:**
    Create symlinks in your `PATH` (e.g., `~/bin` or `/usr/local/bin`). The script uses the calling binary's name to detect which plugin to launch:
    ```bash
    mkdir -p ~/bin
    ln -s ~/workspace/agent-sandbox/scripts/agent-sandbox.py ~/bin/opencode-sandbox
    ln -s ~/workspace/agent-sandbox/scripts/agent-sandbox.py ~/bin/aider-sandbox
    ln -s ~/workspace/agent-sandbox/scripts/agent-sandbox.py ~/bin/claude-sandbox
    ln -s ~/workspace/agent-sandbox/scripts/agent-sandbox.py ~/bin/agent-sandbox
    ```

---

## 🐚 Basic Usage & CLI Examples

Run the sandbox using any of your configured symlinks or CLI arguments:

```bash
# Launches the default plugin (OpenCode) or the symlinked plugin
opencode-sandbox
aider-sandbox
claude-sandbox

# Or explicitly select the plugin via CLI
agent-sandbox --plugin aider
```

### Key Options:
* `--rebuild`: Force an image rebuild.
* `--root`: Run the container as the root user.
* `--microvm`: Launch the container inside a hardware-isolated KVM microVM.
* `--update`: Check for and install the latest version of the plugin's tool from GitHub.
* `--acp`: Run the plugin's Agent Client Protocol server on stdin/stdout for editors such as Zed (see [ACP Mode](#-acp-mode-editor-integration)).
* `--include-dir`: Include additional directory (HostPath:ContainerPath or just HostPath for auto-mount in `/mnt`).
* `--debug`: Show paths, resolved sidecar config, generated Dockerfile, and podman commands.
* `--dry-run`: Output the generated Podman command without executing it.

---

## 🔑 OpenCode Credentials

OpenCode 2 stores saved provider logins (API keys, OAuth tokens such as GitHub Copilot) in its SQLite database, which lives in the per-workspace state directory (`~/.local/share/opencode-sandbox/ws-<hash>/opencode.db`). Logins are therefore **per workspace**, not shared between workspaces. The sandbox no longer mounts a shared `auth.json`: OpenCode 2 only imports that file once, when it upgrades an existing database, and never writes to it again.

Connect a provider once per workspace, either in the TUI with `/connect` or from the command line:

```bash
opencode-sandbox opencode auth login github-copilot
```

The login is kept in the workspace's state directory, so it survives restarts.

There is no browser inside the sandbox. The OpenCode image ships a small `xdg-open` stub that prints the login URL instead of opening it: open that URL (for GitHub Copilot: `https://github.com/login/device`) in a browser on your host and enter the code OpenCode shows.

Providers that read their credentials from the environment (for example Vertex through `GOOGLE_CLOUD_PROJECT` plus a mounted `~/.config/gcloud`) need no login. Pass them with `forward_env`/`mounts` in the [sidecar config](docs/SIDECAR_CONFIG.md).

An `auth.json` left over at `~/.config/opencode-sandbox/auth.json` from earlier versions is no longer used or modified. Delete it once your workspaces are connected.

---

## 🚦 One Sandbox per Workspace

Starting a sandbox takes an exclusive, non-blocking lock on
`ws-<hash>/.sandbox.lock` in the workspace's state directory. A second sandbox
for the **same plugin and workspace** fails immediately instead of running next
to the first one:

```text
❌ Error: Another sandbox is already running for this workspace:
   /home/you/project
   Held by: pid=12345, mode=interactive, started=...
   Two sandboxes sharing one workspace state can corrupt it. Stop the other sandbox and try again.
```

Both instances would otherwise share the same state directory (config,
sessions, SQLite database). The lock is held for the whole build and
container/VM lifetime and is released by the kernel automatically when the
process exits, including `SIGKILL`. Different workspaces, and different plugins
in the same workspace, use separate state directories and locks, so they stay
independent. `--dry-run` does not take the lock.

---

## 🔌 ACP Mode (Editor Integration)

`--acp` runs the plugin's [Agent Client Protocol](https://agentclientprotocol.com)
server inside the sandbox and connects it to the sandbox's stdin/stdout, which
is how editors such as Zed talk to an agent. Currently supported by the OpenCode
plugin. Zed example (`~/.config/zed/settings.json`):

```json
{
  "agent_servers": {
    "OpenCode (Sandbox)": {
      "type": "custom",
      "command": "opencode-sandbox",
      "args": ["--acp"]
    }
  }
}
```

Use the absolute path from `which opencode-sandbox` if Zed cannot find it.

* stdout carries only the protocol: the sandbox banner, warnings, and image
  build output go to stderr, and the container runs with `-i` but no TTY.
* No trust prompts are shown, because stdin belongs to the protocol. New
  privileged workspace config items are denied; approve them with a normal run
  or `--trust-workspace` first.
* Sign in to your provider before starting the editor, for example
  `opencode-sandbox opencode auth login`. The login is stored in the workspace
  state and reused by ACP.
* The first launch may build the workspace image, which can exceed an editor's
  startup timeout. Run the sandbox normally once beforehand.
* **MicroVMs** (`--acp --microvm`, or `"microvm": true`) need **crun 1.31 or
  newer** and the **`passt`** package. ACP then uses passt networking, because
  krun's default TSI networking cannot reach listeners on ephemeral ports
  ([libkrun#818](https://github.com/libkrun/libkrun/issues/818)), which is how
  `opencode acp` starts its private server. Older crun versions cannot start
  passt under rootless krun ([crun#2283](https://github.com/containers/crun/issues/2283))
  and fail with `... HANDLER_CONFIGURE_AFTER_MOUNTS: start passt`. See
  [MicroVMs](docs/MICROVM.md#-acp-mode-in-a-microvm).

---

## 🐚 Custom Commands & Shell Access

You can append custom commands to the sandbox to bypass the default tool and execute packages, scripts, or debug the shell:

### Run a specific direct command:
```bash
aider-sandbox aider --help
opencode-sandbox opencode run "Summarize this project"
```

### Access an interactive Bash shell:
```bash
aider-sandbox /bin/bash
```

### Mount extra directories via CLI:
```bash
agent-sandbox --include-dir ~/projects/shared-libs:/mnt/libs
# Auto-mounts to /mnt/my-data:
agent-sandbox --include-dir ~/my-data
```

---

## 📖 Deep-Dive Documentation

For advanced features, configurations, and extension blueprints, please check our dedicated documentation subfiles:

1.  **[Sidecar Configuration (config.json)](docs/SIDECAR_CONFIG.md):** Detailed explanations of configuration file resolution, layering rules, and JSON schema examples.
2.  **[Trust-On-First-Use (TOFU) & Security Model](docs/TRUST_MODEL.md):** Deep-dive into our security boundaries, safe/privileged keys, TOFU fingerprinting, and container-hardening flags.
3.  **[Plugging & Extending Plugins](docs/PLUGINS_AND_TEMPLATES.md):** Complete blueprints on how to add custom tools and customize hierarchical `Dockerfile.template` resolutions.
4.  **[Hardware-Isolated MicroVMs (krun)](docs/MICROVM.md):** Guide to hardware-enforced virtualization, dynamic host-aware allocations, and our runtime doctor checks.
