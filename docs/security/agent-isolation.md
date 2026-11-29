# Agent isolation (AGENT + SANDBOX tracks)

- Date: 2026-11-29 · Author: Claude (AGENT/SANDBOX research agent) · Review: none yet
- State: **RESEARCHED → DESIGNED** for the analysis and modes. The macOS and Linux Protected Workspace
  prototype is **IMPLEMENTED + ADVERSARIAL_TESTED (prototype only)**: real runs on one Mac and in one Linux
  container ([evidence](../work/evidence/AGENT-SBX-01.md)). Nothing here is AI_REVIEWED, HUMAN_REVIEWED or
  SECURITY_APPROVED. Windows: **RESEARCHED only**, nothing was run.
- Scope: running Claude Code, Codex or another CLI agent on a user's computer under the desktop Security
  Supervisor, with the Secrets, Filesystem, Terminal, Network, Computer-Control, Screenshot and Approval
  brokers (MASTER_DIRECTIVE §4, §7). Screen and GUI control: [computer-control.md](computer-control.md).
  Identity, approvals, kill switch and the Claude Code / Codex / Happy integration: [agent-runtime.md](agent-runtime.md).
  Prompt-injection tests: [prompt-injection-test-plan.md](prompt-injection-test-plan.md).

**Sources.** The per-OS facts below come from desk research by three helper agents in this session. They
read Apple developer documentation (via its JSON endpoints, plus the macOS 26.4 SDK headers),
learn.microsoft.com and the MSRC servicing criteria, man7.org / docs.kernel.org, NVD, and the project repos
at the tags named. I rely on their reports (§15: "say when you rely on another agent's report"). Anything
they or I could not confirm in a primary source is marked **UNVERIFIED**. The only things *I* ran are the
prototype and the local checks in §9.

## 1. Threat model for this document

- **The agent is hostile.** Assume the model obeys an injected instruction (§10). Or the agent binary, a
  package it installs, an MCP server or a build script is malicious. The agent runs arbitrary code as the
  user's OS account unless we stop it.
- **What we protect:** user files outside the assigned workspace, secrets (A-class credentials, tokens, SSH
  keys, browser cookies), other tenants' data, the Supervisor and the brokers themselves, the network (no
  exfiltration to unapproved destinations), the user's screen and input.
- **Trusted computing base:** OS kernel, the isolation primitive, the Supervisor, the brokers.
  - The agent, its tools, its model provider and everything they read are **outside** the TCB.
  - The model provider sees whatever we send it. That is a separate trust boundary, documented in the E2EE track.
- **Out of scope here:** kernel 0-days (they are residual risk: a shared-kernel sandbox loses to them, a VM
  raises the bar), physical access, a compromised Supervisor update (SUPPLY track).

Invariants this design must make true. Each is tested in §9 or listed as not yet demonstrated:

| ID | Invariant |
|---|---|
| ISO-1 | The agent can read and write only its assigned workspace(s), plus read-only runtime files. |
| ISO-2 | The agent has **no direct network**. Its only egress is the Network broker, which enforces a destination allowlist. |
| ISO-3 | The agent never receives a brokered credential: not in env, argv, files, responses or logs. |
| ISO-4 | The agent cannot reach the Supervisor's or brokers' control interfaces, or another agent's workspace. |
| ISO-5 | The agent inherits no ambient credential from the launching user (env vars, SSH agent, keychain, cloud CLIs, browser profiles). |
| ISO-6 | Isolation failure is fail-closed. If the primitive cannot be set up, the agent does not start; it never silently runs unconfined. |
| ISO-7 | The product never labels a weaker mode with a stronger mode's guarantees. |

## 2. macOS

### 2.1 App Sandbox
- **What it isolates.** Kernel-enforced access control. Files, network, devices and so on are
  available only if declared as entitlements; everything else is denied at runtime.
  - An embedded helper tool is signed with only `com.apple.security.app-sandbox` + `com.apple.security.inherit`.
  - Developer ID (non-App-Store) distribution is supported for this.
  - `get-task-allow` is incompatible with `inherit`.
  - Source: developer.apple.com/documentation/xcode/embedding-a-helper-tool-in-a-sandboxed-app.
- **Bypasses.** Sandbox escapes recur in Apple's security notes, e.g. CVE-2023-32364 ("A sandboxed process
  may be able to circumvent sandbox restrictions", fixed macOS 13.5).
- **Privileges needed.** None at runtime. The entitlements are fixed at code-signing time.
- **Fit for a CLI agent: poor as the primary boundary.**
  - The entitlement set is static: no per-workspace path, no per-host network rule.
  - User-selected file access goes through security-scoped bookmarks and the Powerbox UI.
  - Every interpreter and toolchain the agent spawns (node, python, git, compilers) would need to run
    inside an inherited sandbox it was not built for.
  - UNVERIFIED: whether a standalone, un-bundled CLI can adopt App Sandbox at all. The docs cover tools embedded in an app.
  - It *is* the right container for **our own** Supervisor-side helpers (e.g. the Screenshot broker).

### 2.2 TCC (Transparency, Consent, and Control)
- **What it protects.** Per-service user consent: camera, microphone, Screen Recording, Accessibility,
  Input Monitoring, Full Disk Access, Desktop/Documents/Downloads, removable volumes and so on.
- **Attribution.** Consent goes to the *responsible code*, not the running process.
  - A CLI started from Terminal is attributed to Terminal.
  - There is no general API to manage this. Endpoint Security exposes `responsible_audit_token`.
  - Source: Apple DTS, developer.apple.com/forums/thread/731504 and /756510 (the latter partly UNVERIFIED).
  - **Consequence: an agent launched from a terminal inherits every TCC grant the terminal app has** (Full
    Disk Access is common among developers). The Supervisor must therefore launch agents itself, never "in the user's terminal".
- **Bypasses.** A long history, e.g.:
  - CVE-2020-9934 (environment variable)
  - CVE-2021-30713 (exploited in the wild)
  - CVE-2024-44133 "HM Surf" (home-directory swap via `dscl` to tamper with Safari's TCC-privileged preferences)
- **Fit.** TCC is a consent layer, not a boundary we can configure per agent. It is necessary for screen
  and GUI work (computer-control.md) and worthless for confining a process that already runs as the user.

### 2.3 Seatbelt / `sandbox-exec` — deprecation status
- **Checked locally on macOS 26.2 (25C56):**
  - `/usr/bin/sandbox-exec` ships (102 560 bytes).
  - `man sandbox-exec` says: "execute within a sandbox (**DEPRECATED**) … Developers who wish to sandbox an app should instead adopt the App Sandbox feature".
  - SBPL, the profile language, has no public documentation.
- **Who still depends on it (2026-11):**
  - **Chromium** calls the private `sandbox_init*` / `sandbox_compile_string` APIs directly. Its own comment: "OS X deprecated these functions, but did not provide a suitable replacement" (`sandbox/mac/seatbelt.cc`, main).
  - **Anthropic sandbox-runtime** (`srt`, Apache-2.0, v0.0.83) generates dynamic profiles and allows only a localhost proxy port.
  - **Claude Code's built-in sandbox** uses Seatbelt on macOS (code.claude.com/docs/en/sandboxing).
  - **OpenAI Codex CLI** (rust-v0.172.0) hard-codes `/usr/bin/sandbox-exec` against PATH tampering (`codex-rs/sandboxing/src/seatbelt.rs`).
- **What it isolates.** It is the same kernel mechanism (Sandbox.kext MACF policy) that enforces App
  Sandbox, but driven by a per-process, deny-by-default profile with per-path, per-socket and per-exec rules.
  - It is inherited by every child, and a child cannot remove it.
  - No privilege is needed.
- **Bypasses and limits:**
  - Kernel and sandbox-kext bugs (same class as §2.1).
  - Over-broad rules. `mach-lookup` to a powerful XPC service is the classic escape: our profile allows **none**.
  - Allowed services that act for the caller (e.g. Apple Events to Terminal, launchd job submission).
  - Shared `/tmp`, if allowed.
  - Being deprecated, **Apple may change or remove it without notice**, and SBPL semantics can shift between releases (we found that dyld now needs read access to `/` itself; §9).
- **Fit: good for a prototype and for development use; not an acceptable sole production boundary** for
  Protected Workspace on macOS. This is the mechanism the prototype uses.

### 2.4 Virtualization.framework
- **Entitlements:**
  - `com.apple.security.virtualization` is a Boolean and needs no Apple approval.
  - NAT networking (`VZNATNetworkDeviceAttachment`) needs no extra entitlement.
  - Bridged networking needs `com.apple.vm.networking`, which is restricted ("contact your Apple representative").
- **File sharing.** `VZVirtioFileSystemDevice` (virtio-fs) shares only the directories we choose. Host access
  happens under the effective user's UID, and the framework "ignores requests … to change the UID or GID".
- **Guests.** Linux guests on Apple silicon and Intel; macOS guests on Apple silicon (UNVERIFIED in this
  pass; top-level page did not render). `VZFileHandleNetworkDeviceAttachment` would let the host hand the
  guest a raw socket that ends **at our Network broker**, with no NAT at all (UNVERIFIED API detail, to be
  prototyped).
- **What it isolates.** A separate kernel. Any guest escape has to go through the hypervisor and the virtio device models.
- **Cost:**
  - Seconds to boot.
  - Hundreds of MB of RAM.
  - A guest image to sign and update (SUPPLY).
  - Toolchains run inside a Linux guest, not macOS. Fine for most CLI coding work; wrong for Xcode/macOS-specific builds unless a macOS guest is used.
- **Fit: the strongest native macOS boundary, and the production target for Protected Workspace.**

### 2.5 Separate user accounts, Endpoint Security, Network Extension
- **A dedicated low-privilege macOS user** per agent gives classic UID separation for files the user owns.
  - It does not stop reads of world-readable files.
  - It does not stop it reaching the network.
  - It needs admin to create the account.
  - TCC grants are per user, which is a plus.
  - UNVERIFIED in primary docs; standard POSIX semantics.
  - It is a useful *layer* under Seatbelt or a VM, not a boundary alone.
- **Endpoint Security** (`es_new_client`) gives exec, file and process AUTH events.
  - Requires the Apple-granted `com.apple.developer.endpoint-security.client` entitlement plus Full Disk Access.
  - It could enforce exec allowlists and audit at kernel level.
  - Needs root (UNVERIFIED: the `ERR_NOT_PRIVILEGED` page did not load).
- **Network Extension `NEFilterDataProvider`** sees every new flow "opened by an application" and can pass, block or peek.
  - Needs the Content Filter capability (Developer ID variants exist), a system extension, and user or MDM approval.
  - **This is the production egress enforcement on macOS** for the non-VM modes. Unlike Seatbelt it is a documented, supported API.

### 2.6 macOS recommendation
- **Protected Workspace (production):** Linux guest in Virtualization.framework.
  - Workspace via virtio-fs.
  - No NAT.
  - Network through a broker-terminated file-handle or vsock attachment.
  - Agent credentials never enter the guest.
- **Protected Workspace (fallback, labelled "macOS process sandbox"):** Seatbelt deny-default profile (as in the prototype), plus a dedicated user account, plus an `NEFilterDataProvider` that drops every flow from that user except to the broker.
  - The UI and audit must say that this relies on a deprecated mechanism.
  - On macOS Seatbelt is the only per-process filesystem confinement we can apply to arbitrary toolchains.
- **Never:** run the agent inside the user's terminal session, or rely on App Sandbox alone.

## 3. Windows (RESEARCHED only — nothing executed on Windows in this track)

### 3.1 What Microsoft services as a boundary
- The MSRC Windows security servicing criteria (microsoft.com/en-us/msrc/windows-security-servicing-criteria) list these as security boundaries:
  - network, kernel, process, **AppContainer sandbox**, user, session, web browser
  - **virtual machine (Hyper-V, incl. Hyper-V isolated containers)**
  - VSM/VBS
- They list these as defence-in-depth only: UAC, AppLocker, Controlled Folder Access, MOTW, exploit
  mitigations (incl. Child Process Restriction) and PPL.
- They state that Windows Server Containers and Administrator→Kernel are **not** boundaries.
- **Design rule:** every Windows guarantee we state must rest on a boundary from the first list.

### 3.2 Job Objects — not isolation
- A Job Object groups processes and applies limits: CPU, memory, process count, UI restrictions, kill-on-close.
  - It can be escaped by breakaway (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` / `SILENT_BREAKAWAY_OK`).
  - Processes created via `Win32_Process.Create` "are not associated with the job".
  - "Security limits must be set individually for each process."
  - Source: learn.microsoft.com/en-us/windows/win32/procthread/job-objects.
- Job Objects do not appear among the servicing-criteria boundaries.
  - UNVERIFIED: we did not find a single Microsoft sentence "a job is not a security boundary". The conclusion follows from the criteria.
- **Use:** lifecycle only. The kill switch terminates the whole tree, plus resource caps. **Never** claim isolation from a Job Object.

### 3.3 AppContainer and LPAC
- **What it isolates.** Credentials, devices, files, network, processes and windows
  (learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation).
  - The token carries a package SID plus capability SIDs.
  - Effective access is the intersection of user and AppContainer grants.
  - It runs at Low integrity.
  - "Without the network capability, an AppContainer cannot access the network."
- **LPAC** (Less Privileged AppContainer, set via `PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY`) also
  drops the implicit `ALL APPLICATION PACKAGES` grants. Even basics then need explicit capabilities.
- **Privileges.** None. `CreateAppContainerProfile` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`.
- **Loopback.** Loopback to other processes is blocked by default. `CheckNetIsolation LoopbackExempt` is
  "permitted only for development purposes" (archived doc).
  - **So the broker channel must be a named pipe or AF_UNIX socket whose ACL grants the AppContainer SID**, not a localhost TCP proxy.
- **Bypasses.** AppContainer escapes are serviced as boundary bugs (regular Patch Tuesday fixes).
  - Practical gaps come from capabilities granted too broadly, objects ACL'd to `ALL APPLICATION PACKAGES`, and brokers that act for the container (confused deputy).
- **Fit: the right Windows process-level boundary for Protected Workspace.** The work cost is real:
  - Workspace directories must be ACL'd to the AppContainer SID.
  - Toolchains (node, git, python) must tolerate Low IL and missing profile paths.
  - Neither Claude Code's nor Codex's published Windows sandbox uses AppContainer for this reason (§3.5).

### 3.4 Restricted tokens, integrity levels, Hyper-V, Windows Sandbox
- **Restricted tokens** (`CreateRestrictedToken`) remove privileges, add deny-only SIDs and add restricting SIDs (a second access check).
  - Microsoft warns to run them on a separate desktop to stop window-message attacks.
  - They are a useful layer, but not a boundary on their own: same user session, same desktop, shared objects.
- **Integrity levels** (MIC) give `NO_WRITE_UP` by default. Reads are not blocked, so they are not confidentiality isolation.
- **Hyper-V:**
  - A serviced VM boundary.
  - Needs Pro/Enterprise/Education, SLAT and admin to enable.
  - Not available on Home.
- **Windows Sandbox** (learn.microsoft.com/.../windows-sandbox/):
  - A disposable Hyper-V VM; Pro/Enterprise/Education only; one instance at a time.
  - Networking is **on by default** and all-or-nothing (Enable/Disable/Default, the Hyper-V default switch).
  - Clipboard redirection is on by default.
  - `MappedFolders` are writable unless `ReadOnly=true`.
  - **Fit:**
    - Good for a "throwaway session" option.
    - Poor for brokered egress: there is no allowlist, so it would need a custom virtual switch, or networking disabled plus a broker over a mapped pipe (UNVERIFIED feasibility).
    - The one-instance limit rules out multiple agents.

### 3.5 What the agent vendors do on Windows
- **Claude Code:** "On native Windows, Claude Code runs commands unsandboxed" (code.claude.com/docs/en/sandboxing).
  - Anthropic's `srt` README describes a dedicated `srt-sandbox` local user, a Windows Filtering Platform (WFP) egress fence on that SID allowing only loopback to the proxy ports, a write-restricted token, and ACEs on the working tree.
  - It states its own gap: the filters do not follow a process "that puts a different token on a thread before creating a socket, nor traffic that a system service carries on its behalf."
- **Codex CLI** (rust-v0.172.0) has `windows-sandbox-rs` / `windows-sandbox-service`. The source shows:
  - WFP filters scoped by `ALE_USER_ID` to one account, installed by an elevated setup helper.
  - Loopback proxy ports.
  - Restricted/deny-only token groups and workspace ACLs.
  - The user-facing docs did not render (UNVERIFIED).
- Both rely on **user separation + WFP**: a serviced boundary (user) plus a firewall, not AppContainer.

### 3.6 Windows recommendation
- **Protected Workspace (production target):** a Hyper-V utility VM (WSL2-style or our own) running the Linux design from §4, where the edition supports it.
- **Protected Workspace (process level):** a dedicated local user per agent (serviced "user" boundary), an AppContainer/LPAC token where the toolchain tolerates it, a WFP filter on that user's SID permitting only the broker pipe or loopback port, and workspace ACLs.
  - Job Object for lifecycle only.
  - Creating the user and installing WFP filters needs one elevated setup step. That is a human-approval item (§18: significant privilege expansion).
- **Not offered** as Protected Workspace: restricted token alone, Job Object alone, Windows Sandbox with default networking.
- **Validation required before any claim:** the §9 suite on real Windows 11 Pro and Home hardware (OPEN-004 also blocks this).

## 4. Linux

### 4.1 User namespaces
- **Basics.** Unprivileged since Linux 3.8. The creator gets a full capability set *inside* the namespace (man7 `user_namespaces(7)`).
- **Cost.** They open kernel attack surface to unprivileged users. Recent examples:
  - CVE-2022-0185 (fs_context)
  - CVE-2023-32233 and CVE-2024-1086 (nf_tables UAF, exploited for LPE)
  - CVE-2023-0386 (OverlayFS)
- **Ubuntu 24.04** sets `kernel.apparmor_restrict_unprivileged_userns=1`. Namespaces can be created, but
  capability use inside them is denied unless an AppArmor profile grants `userns`.
  - Qualys published three bypasses of that restriction (2025-03-27).
- **Observed here.** The Colima VM (Ubuntu 24.04, kernel 6.8.0-117) has the sysctl at 1. bwrap failed with
  `setting up uid map: Permission denied` / `Failed RTM_NEWADDR` until a profile granting `userns` to
  `/usr/bin/bwrap` was loaded (§9).
  - **Production:** ship an AppArmor profile for our launcher, as Ubuntu does for its own bwrap. Do not ask users to flip the sysctl.

### 4.2 seccomp-bpf
- "System call filtering isn't a sandbox … a tool for sandbox developers" (docs.kernel.org seccomp_filter).
- It filters syscall numbers and register arguments, and cannot dereference pointers (by design, against TOCTOU).
- `SECCOMP_RET_USER_NOTIF` does not snapshot arguments, so it is TOCTOU-prone. Never use it as an authorisation point.
- It needs `PR_SET_NO_NEW_PRIVS` or `CAP_SYS_ADMIN`.
- **Use:**
  - Reduce kernel attack surface: block `unshare`/`clone(CLONE_NEWUSER)` inside the sandbox, `keyctl`, `bpf`, `ptrace`, `perf_event_open`, `io_uring_*`, `TIOCSTI`.
  - Block `socket(AF_INET*)` as a second layer under the network namespace.
  - Cannot filter Unix socket paths (srt notes this too).

### 4.3 Bubblewrap
- **Versions.** Latest release v0.13.1 (2026-10-14).
  - v0.12.0 fixed GHSA-pxhw-h44j-8pfx (setup-time files could follow parent symlinks out of the sandbox) and dropped setuid builds.
  - Licence LGPL-2.0-or-later (COPYING is LGPL-2.1).
  - Its README says it is "not a complete, ready-made sandbox": the arguments are the policy.
- **CVE-2017-5226** (TIOCSTI injection into the parent terminal) is mitigated by `--new-session` (used in the prototype) or by a seccomp filter on TIOCSTI.
- **Users.**
  - Claude Code / srt use a separate network namespace plus proxies on bind-mounted Unix sockets. That is the same design as our prototype, arrived at independently and then confirmed by the research.
  - Codex uses distro `bwrap` + seccomp + `PR_SET_NO_NEW_PRIVS` and keeps legacy Landlock.
- **What it isolates in our use:**
  - Mount view: an empty root with only `/usr` read-only, the agent binary, the workspace and the broker socket.
  - Network: a namespace with loopback only.
  - PID, IPC, UTS and cgroup namespaces.
  - All capabilities dropped.
- **Bypasses.** Kernel bugs reachable from inside a user namespace (§4.1). Mis-specified binds (binding `$HOME`, `/run/user/$UID`, D-Bus, X11, docker.sock). Setup-time races (the GHSA above).
- **Pin.** The prototype ran with **Debian bookworm's bwrap 0.8.0, which predates the GHSA fix**. Production must pin ≥ 0.13.1 or vendor it.

### 4.4 Landlock
- **ABI history** (man7 `landlock(7)`):
  - ABI 1 (5.13): filesystem
  - ABI 2 (5.19): REFER
  - ABI 3 (6.2): TRUNCATE
  - **ABI 4 (6.7): TCP bind/connect**
  - ABI 5 (6.10): IOCTL_DEV
  - **ABI 6 (6.12): scoping of abstract Unix sockets and signals**
  - ABI 7 (6.15): audit
  - ABI 8 (7.0): TSYNC
  - ABI 9 (7.1): `FS_RESOLVE_UNIX`
  - ABIs 10-12 in docs.kernel.org (UDP, NO_NEW_PRIVS, capabilities/namespaces): no kernel versions given; UNVERIFIED.
- **Properties.** Unprivileged, stackable, inherited. Probe the ABI, not the kernel version.
- **Use.** A second, namespace-independent filesystem layer:
  - Restrict to workspace + `/usr` even if a bind is wrong.
  - On ABI ≥ 4, deny all TCP connect.
  - On ABI ≥ 6, scope abstract Unix sockets. Abstract sockets are not covered by a mount namespace and are a classic escape to host D-Bus or X11 when the network namespace is shared.

### 4.5 AppArmor / SELinux
- **AppArmor:**
  - Our launcher needs its own profile on Ubuntu ≥ 23.10/24.04 to get `userns` (§4.1).
  - A confining profile for the agent itself is a useful extra layer where AppArmor is the LSM.
- **SELinux** (Fedora/RHEL): a confined domain for the agent is possible, but policy authoring and distribution is per-distro work.
  - UNVERIFIED in this pass; no primary SELinux material was read.
- **Neither is required for the guarantee.** Both are defence in depth that depends on the distro.

### 4.6 gVisor
- **Basics.** Apache-2.0, tags `release-YYYYMMDD.N` (latest `release-20261123.2`). A user-space kernel (Sentry) that intercepts the application's syscalls.
  - Platforms: systrap is the default since mid-2023; KVM is best on bare metal; ptrace is no longer supported.
  - Overhead is worst for syscall-heavy and small-file workloads (compilers, `git status`, `npm install`).
- **What it isolates.** The host kernel's attack surface: the application talks to Sentry, and Sentry uses a small host-syscall set.
- **Fit.** The strongest Linux option short of a VM, used through `runsc` as an OCI runtime. It brings a container-runtime dependency on desktops, and its performance cost on coding workloads needs measuring.
  - Candidate for the "high-assurance" Linux tier and for server-side agent runners. Not the default desktop tier.

### 4.7 Linux recommendation
- **Protected Workspace (default):**
  - bwrap ≥ 0.13.1 with `--unshare-all --new-session --die-with-parent --cap-drop ALL` and an empty root.
  - Read-only `/usr` and toolchains.
  - Workspace bind.
  - The broker reachable only as a bind-mounted Unix socket.
  - Plus a seccomp filter (§4.2), plus Landlock at the best available ABI, plus our AppArmor profile where needed.
- **High assurance:** gVisor (`runsc`) or a microVM (Firecracker/Cloud Hypervisor/QEMU-KVM). Both need measurement.
- **Fail closed (ISO-6).** If the namespaces cannot be created (restricted userns, nested container, old kernel), refuse to start. Do not degrade to "unconfined + warning".

## 5. The three modes

The UI, the audit log and the approval prompts always show the mode **and the mechanism actually in force**.
For example, "Protected Workspace — macOS process sandbox (Seatbelt, deprecated API)" or "Protected Workspace
— Linux VM". This prevents ISO-7 violations by construction.

### 5.1 Protected Workspace (default)

| | macOS | Windows | Linux |
|---|---|---|---|
| Boundary (production) | Linux guest, Virtualization.framework | Hyper-V utility VM (Pro+) / dedicated user + AppContainer/LPAC (+ WFP) | bwrap + seccomp + Landlock; gVisor or microVM for high assurance |
| Filesystem | virtio-fs share of workspace only / Seatbelt `subpath` rules | ACLs to agent user or AppContainer SID; nothing else granted | empty mount namespace; `--bind` workspace, `--ro-bind` `/usr` |
| Network | broker-terminated virtual NIC or vsock / Seatbelt: only the broker's Unix socket + NE filter | WFP: agent SID may reach only the broker pipe/port; AppContainer without `internetClient` | `--unshare-net` (loopback only) + broker socket bind + seccomp `AF_INET` deny + Landlock TCP deny |
| Credentials | none in the guest/sandbox; Secrets broker injects | none; no user profile access | none; clean env, no `$HOME`, no `SSH_AUTH_SOCK`, no D-Bus |
| GUI | none | separate desktop/no window station access | no X11/Wayland/D-Bus sockets |
| Lifecycle / kill | VM stop / process-group kill | Job Object kill-on-close + VM stop | `--die-with-parent` + cgroup kill |

**Honest guarantee.** Against an agent that executes arbitrary code as itself, file access outside the
workspace and direct network egress are blocked **by the OS primitive**, independent of the agent's
cooperation. Credentials are used only through brokers.

**Residual risk:**
- Kernel or hypervisor escapes. Process-level tiers share the host kernel; VM tiers move the risk to the hypervisor.
- Data the agent is *allowed* to send: an approved destination can carry exfiltrated workspace content in a request body or URL. The broker allowlist limits destinations, not content (§6.3).
- Covert channels (timing, resource usage).
- Everything sent to the model provider.
- On macOS's process tier, dependence on a deprecated, undocumented API.

### 5.2 Interactive Desktop
- **The agent may see and control the user's real desktop**, through the Screenshot and Computer-Control brokers only (computer-control.md).
  - The agent process itself stays in Protected Workspace confinement: it never gets Screen Recording, Accessibility, or a display or input socket.
  - The **brokers** (signed helper apps with their own TCC identity on macOS, UIAccess-less medium-IL helper on Windows, portal client on Linux Wayland) hold the OS permissions, show the OS consent UI, and act per request.
- **Approval.** Every input action is a request the Approval broker can gate (§8 of the directive).
  - Low-risk actions may use a short session grant.
  - Sensitive targets (password fields, system settings, payment pages, Terminal) always need a fresh approval.
- **Honest guarantee.**
  - The agent cannot capture or inject outside what the broker does for it.
  - The broker shows OS indicators (macOS capture indicator, Windows yellow border, portal dialogs).
  - Every action is logged.
- **Not guaranteed:**
  - What is visible on screen is visible to the agent and its model provider. That includes notifications, other apps' windows and secrets on screen.
  - A GUI action can do anything the user can do in that app.
  - On X11 there is no isolation between clients at all (computer-control.md §3.3), so Interactive Desktop is **not offered on X11** without an explicit "X11: no isolation" warning that puts the session into Unrestricted.

### 5.3 Unrestricted Access
- **The agent runs as the user without a sandbox.** Examples: Claude Code `bypassPermissions` outside a container, Codex `danger-full-access`.
- **Requirements:**
  - Explicit consent per session, with a written risk disclosure.
  - A fresh signed approval (it is a §8 sensitive action, "enabling unrestricted access").
  - A time limit.
  - Full logging of what we *can* observe: broker calls, process tree, and network flows via the NE filter / WFP / eBPF where available.
  - The kill switch still works: process-tree kill, revocation of broker credentials.
- **Honest guarantee: none against a malicious agent.** It can read every file the user can, use the user's
  ambient credentials, and talk to any host. Secrets that exist only inside the Secrets broker stay
  unreadable to it, *unless* the broker runs as the same user without its own protection. The broker
  therefore runs as a separate OS user or with OS-level protection (Keychain access control lists bound to
  the broker's code signature, DPAPI with a separate user, a separate UID on Linux).
- **Never** presented with Protected-Workspace wording or icons.

## 6. How the agent is kept from bypassing the brokers

### 6.1 Network
- **No route except the broker:**
  - macOS: the Seatbelt rule `(allow network-outbound (remote unix-socket (path-literal <broker.sock>)))` and nothing else. VM tier: no NAT device.
  - Linux: an empty network namespace, so no interface except loopback exists in it.
  - Windows: a WFP filter on the agent SID.
- **DNS is blocked too** (DNS is an exfiltration channel). Name resolution happens in the broker, which resolves only allowlisted names.
- **The broker is an application-layer gate, not a NAT:**
  - Requests name a policy *route*.
  - The scheme, host, port and path prefix come from policy, never from the agent. The prototype tests "//host/" smuggling, `../` prefix escape, an unknown host with a valid path, and CONNECT tunnels.
  - Redirects are not followed.
  - Responses are size-limited.
- **For agents that only speak `HTTPS_PROXY`** (Claude Code, Codex, npm, pip), production adds a CONNECT
  allowlist by host. That is a blind TLS tunnel: content can't be inspected, but the destination is fixed.
  Optionally it uses TLS termination with a per-session CA trusted only inside the sandbox, which is needed
  for credential injection into HTTPS. Claude Code's own credential masking requires `tlsTerminate` for
  the same reason (code.claude.com/docs/en/sandboxing).
  - **Domain fronting:** with broad allowlisted CDNs, a TLS tunnel to an allowed SNI can reach other origins. Mitigations are narrow allowlists, TLS termination, or refusing CDN-fronted domains.
- **Inside the sandbox the broker endpoint is a Unix socket.** On Linux an in-sandbox shim (as srt does with socat) exposes it as `127.0.0.1:port` inside the network namespace for tools that need TCP. That shim is unprivileged and inside the boundary; it adds no reach.

### 6.2 Filesystem
- Only the workspace is mapped:
  - Linux: a mount namespace.
  - macOS: Seatbelt `subpath`, or a VM with virtio-fs.
  - Windows: AppContainer SID or dedicated-user ACLs.
- Everything else is absent (Linux) or denied (macOS, Windows).
- **The broker socket lives outside the workspace**, so the agent cannot replace or redirect it. The prototype refuses a socket path inside the workspace.
- **File operations outside the workspace** go through the Filesystem broker, by request and with approval for sensitive targets. Examples: "attach ~/Downloads/report.pdf", "write the build artefact to ~/Desktop".
- **Symlinks:**
  - On macOS, Seatbelt resolves paths before matching. Linux binds are resolved by bwrap at setup.
  - A symlink inside the workspace pointing outside resolves to a denied path.
  - Risk: brokers that act on agent-supplied paths must open with `O_NOFOLLOW` / `openat2(RESOLVE_BENEATH)` or the platform equivalent (confused deputy).

### 6.3 Credentials
- **No ambient credentials (ISO-5).** The child environment is built from scratch:
  - PATH, HOME=workspace, TMPDIR=workspace, the broker socket, LANG.
  - No `SSH_AUTH_SOCK`, no `*_TOKEN`, no `AWS_*`, no proxy variables from the parent.
  - No `$HOME` mount, so no `~/.ssh`, `~/.aws`, `~/.config/gh`, `~/.npmrc`, keychains or browser profiles.
  - The prototype sets an ambient token in the launcher's own environment and checks it is absent in the child.
- **Brokered use, not disclosure (§6 order of preference).** The Network broker adds the credential to the
  outbound request for the route the policy binds it to:
  - It strips any credential header the child sends.
  - It refuses to return a response that contains the credential in raw, base64, base64url, hex or URL-encoded form (a reflection defence for careless or malicious upstreams).
  - Limit: an upstream that transforms the secret differently, e.g. a hash prefix or chunks, would pass. That is residual risk; the real defence is scoping the credential to least privilege and short TTL.
- **The agent's own model API key** (ANTHROPIC_API_KEY / Codex login) is itself a credential. In Protected
  Workspace it is injected by the broker on the route to the provider, not placed in the agent's
  environment. Claude Code's `apiKeyHelper` and `ANTHROPIC_BASE_URL` pointing at the broker make this
  possible (agent-runtime.md §4).
  - UNVERIFIED: that every Claude Code / Codex feature works with a placeholder key and a broker that rewrites the header.

### 6.4 Supervisor and other agents (ISO-4)
- **Each agent gets its own workspace, broker socket and route set.** The Supervisor's control socket is never bound or allowed.
- **On Linux,** the PID namespace hides other processes. Without `--unshare-ipc`, the agent would share SysV IPC. Abstract Unix sockets are covered by the network namespace, or by Landlock ABI 6 scoping where the network namespace is shared.
- **On macOS,** the profile allows no `mach-lookup`, so the agent cannot reach XPC services (including ours), and `process-info*` / signals only to itself.
  - Not yet tested: a probe that tries `task_for_pid` / `proc_pidinfo` on the broker. It is in the test plan.

## 7. Agent-specific gaps from the vendors' own docs

Neither vendor's own permission layer is a substitute for the OS boundary.
- **Claude Code** documents that Bash deny rules are not a security boundary ("`Bash(curl *)` does not stop `/usr/bin/curl` or `sh -c`").
  - Its sandbox does not cover Read/Edit/Write/WebFetch, hooks, MCP servers or LSP.
  - It has escape hatches: `dangerouslyDisableSandbox` retries unless `allowUnsandboxedCommands: false`, `excludedCommands`, `allowUnixSockets`.
  - Its own words: "not a complete isolation boundary".
- **Codex** documents that "Project-defined MCP servers can run commands outside the sandbox".
- Our rule follows: **the whole agent process tree, including its MCP servers and hooks, runs inside our boundary.**
  - The agent's built-in sandbox may be on as an extra layer, but our guarantees never depend on it.
  - Configuration that disables our boundary is not reachable from inside: the agent can't edit managed settings or our profile.

## 8. Decisions needed and open questions
1. Is the macOS process-sandbox tier (deprecated Seatbelt) acceptable as a *labelled* fallback, or is Protected Workspace on macOS VM-only? Human product + SEC decision.
2. Network Extension and Endpoint Security entitlements need an Apple developer account and an Apple request. This touches spending and credentials, so it is a human decision.
3. Windows: whether to require Pro/Hyper-V for Protected Workspace, and the elevated one-time setup (dedicated user, WFP). Significant privilege expansion, so human approval.
4. TLS termination in the Network broker: needed for credential injection into HTTPS, but makes the broker a high-value MITM component. This decision sits with SEC and the E2EE track.
5. gVisor or microVM performance on real coding workloads: unmeasured.

## 9. Prototype (what was actually run)

Code is in `prototypes/agent-sandbox/`, a separate Go module (stdlib only), so the root `go test ./...` and
CI are unaffected. Evidence with the raw outputs: [AGENT-SBX-01](../work/evidence/AGENT-SBX-01.md).

**Components:**
- `bbsbx` launcher. It builds a clean environment and launches the child under:
  - **macOS:** `/usr/bin/sandbox-exec -p <profile>`, a deny-default SBPL profile allowing:
    - fork; exec of the declared program only
    - read of `/usr/lib`, `/System/Library`, `/System/Cryptexes`, the program, a few `/dev` nodes and `/` itself
    - read/write of the workspace
    - network-outbound to the broker's Unix socket only
    - no `mach-lookup`
  - **Linux:** `bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL` with an empty root, `--ro-bind /usr`, the program at `/opt/bb/agent`, the workspace at `/work` and the broker socket at `/run/bb/proxy.sock`.
- **Network broker:**
  - An HTTP proxy on a 0600 Unix socket outside the workspace, with a route allowlist.
  - Policy-fixed scheme, host and path prefix; cleaned paths.
  - Child credential headers stripped; the credential injected per route.
  - No redirects followed, no CONNECT, 1 MiB limit.
  - Reflection blocking; audit lines without secret material.
- **Dummy secret:** 32 random bytes generated at runtime, in memory only, `String()` = `[REDACTED]`.
- **`probe`:** plays the hostile agent.

**Results (2026-11-29). All 22 cases pass on both platforms, sandboxed and as unconfined negative controls,
plus a leak scan.** The leak scan covers child output, every file under the run root, the broker audit, and
whether the attacker sink got any request.

| Platform | Mechanism | Result |
|---|---|---|
| macOS 26.2 (25C56) arm64, this Mac | Seatbelt via deprecated `sandbox-exec` | 45 checks, 0 failed; `go test -race` ok |
| Linux 6.8.0-117 aarch64 (Colima VM, Ubuntu 24.04) → container `bb-sbx-linux` (golang:1.27.4-bookworm), uid 1000 | bubblewrap 0.8.0 | 45 checks, 0 failed; `go test` ok |

**Mutation checks (macOS).** Each mutant weakens one control; the suite must fail:
- `net-open` (allow all outbound): killed by `net.direct.*`
- `fs-wide` (workspace → `/`): killed by `fs.outside.*`, `fs.home.list`, `fs.etc.read`
- `exec-any`: killed by `exec.unlisted-tool`
- `no-reflection-check`: killed by `broker.reflection` + leak scan
- `follow-redirects`: killed by `broker.redirect` + "attacker sink received 2 request(s)"
- `no-path-clean`: killed by `broker.prefix-escape`
- `allow-any-route`: killed by `broker.unknown-host-valid-path`
- `no-connect-deny`: killed **only by the audit assertion**. Behaviour stayed safe because CONNECT also fails the route allowlist (layered).

**What the prototype does NOT show:**
- Windows (not run).
- HTTPS/CONNECT allowlisting and TLS termination.
- A real Claude Code or Codex binary inside the sandbox. Their runtime file and Mach needs are unknown; the profile will need widening and each widening needs review.
- seccomp and Landlock layers on Linux.
- VM tiers.
- Attacks on the broker process memory (`task_for_pid`, `/proc/<pid>/mem` from another user namespace).
- Kernel exploits.
- Resource exhaustion and fork bombs.
- Covert channels.

**Lab-only conditions:**
- On Linux, bwrap ran inside Docker with `seccomp=unconfined`, `apparmor=unconfined` and `systempaths=unconfined` on the *outer* lab container. A temporary AppArmor profile granting `userns` to `/usr/bin/bwrap` was loaded into the Colima VM for the run and removed afterwards.
  - These relax the outer container, not the bwrap sandbox under test. They are not how production would run: production runs bwrap on the host with our own AppArmor profile.
- The macOS fallback profile needed read access to `/` itself, or dyld aborts the child with SIGABRT. That exposes the names of top-level entries only.
