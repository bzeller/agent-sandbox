# Hardware-Virtualized MicroVM Runtime (`krun`)

`agent-sandbox` supports running standard container images inside a hardware-virtualized **MicroVM** using **`crun` + `libkrun` (invoked via the `krun` runtime)**. 

This represents the absolute gold standard of sandboxing security. Instead of sharing your host's Linux kernel (traditional namespace containers), the guest processes execute on a **completely isolated guest Linux kernel** inside a lightweight virtual machine.

---

## 🚀 Running in a MicroVM

To promote any sandbox session to a hardware-isolated MicroVM, simply run:

```bash
# Pass the command line flag
aider-sandbox --microvm
```

Or declare it permanently inside your trusted configuration (`~/.config/aider-sandbox/config.json`) or your project's sidecar:

```json
{
  "microvm": true
}
```

---

## 🧠 Sane Dynamic Hardware Allocations

You don't need to worry about manually sizing CPU and RAM allocations for your MicroVMs. `agent-sandbox` dynamically queries your host's physical hardware on startup and configures sane defaults:

*   **vCPUs:** Allocates **50% of your host's physical cores** (minimum 1 core), keeping compilation and AI logic incredibly fast while leaving plenty of capacity for your host IDE and background tasks.
*   **Memory (RAM):** Allocates **20% of your host's total physical memory** (minimum 1024 MiB), providing ample headroom without starving host-side editors.

### Custom Resource Overrides
If you want to pin allocations manually, you can override these defaults in your configuration (only valid when `"microvm": true` is enabled):

```json
{
  "microvm": true,
  "microvm_cpus": 4,
  "microvm_ram_mib": 4096
}
```

---

## 🔌 ACP Mode in a MicroVM

`--acp` (editor integration) works in a microVM with **crun 1.31 or newer** and the **`passt`** package (`/usr/bin/passt`). Two things differ from a standard container:

*   **passt networking** (`--annotation krun.use_passt=1`). krun's default networking (TSI) cannot reach a guest listener bound to an ephemeral port ([libkrun#818](https://github.com/libkrun/libkrun/issues/818); the fix needs libkrun 2.0), and `opencode acp` starts its private server exactly that way, so the editor would fail with `OpenCode server is unavailable`. passt gives the guest a real NIC with its own loopback. crun versions before 1.31 cannot start passt under rootless krun ([crun#2283](https://github.com/containers/crun/issues/2283)) and fail with `... HANDLER_CONFIGURE_AFTER_MOUNTS: start passt`.
*   **Pipes around the agent.** Without a TTY, the guest's stdin and stdout are virtio-console port devices (`/dev/vport*`). Plain readers such as `cat` handle them, but Bun-based agents like OpenCode never see the client's requests. The agent therefore runs as `cat | agent | cat`, which gives it real pipes; closing stdin still ends the session.

Only ACP mode uses passt. The interactive TUI keeps TSI, which is fine for its fixed-port service.

Before starting, `--acp` checks the `krun`/`crun` version and `/usr/bin/passt`, and stops with a clear message if crun is older than 1.31 or passt is missing. Some crun builds print `crun version UNKNOWN` and report the release on the `commit:` line instead; both forms are recognized. If the version cannot be determined at all, a warning is printed and the sandbox starts anyway.

---

## 🩺 The MicroVM Capability Doctor

To prevent obscure, low-level virtualization crashes, `agent-sandbox` runs a graceful capability scan whenever `--microvm` is requested, checking:

1.  **BIOS KVM Virtualization:** Verifies `/dev/kvm` exists and that the CPU virtualization module (`kvm_intel` or `kvm_amd`) is loaded.
2.  **Host Permissions:** Verifies your host user has read/write access to `/dev/kvm`. If not, it outputs a clean, helpful message prompting you to inspect your local `/dev/kvm` group permissions.
3.  **OCI Runtime Configuration:** Verifies `krun` is configured as a valid OCI runtime in Podman, falling back to verifying `crun` availability (since `krun` is simply a specialized handler for `crun`).

**User identity inside the VM:** Older `krun` versions always boot as root, so the tool is started through `setpriv`, which drops to the `developer` user (UID/GID 1000). Newer crun/libkrun versions already boot the workload as that user; in that case the `setpriv` step is skipped. Thanks to the `--userns=keep-id:uid=1000,gid=1000` mapping, that identity corresponds to your host user, so files written to the workspace are owned by you on the host.

If any check fails, the script performs a clean exit and prints **clear, actionable, and distro-agnostic instructions** in your terminal to resolve the issue!
