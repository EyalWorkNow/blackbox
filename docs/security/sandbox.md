# Agent sandbox: guarantees and limits per platform (SANDBOX, workstream G)

- Code: `services/sandbox` (launcher, broker, policy), `services/sandbox/cmd/bbinit` (Landlock init),
  `services/sandbox/cmd/bbfwd` (broker relay), `services/sandbox/internal/probe` (test-only attacker).
- Decision record: [ADR-0012](../adr/0012-agent-sandbox.md). Research: [agent-isolation.md](agent-isolation.md).
- Evidence and raw output: [docs/work/evidence/SANDBOX.md](../work/evidence/SANDBOX.md).
- Status: **ADVERSARIAL_TESTED** on macOS (Colima VM) and on a Linux engine host (the same VM's
  Ubuntu kernel, used directly). GitHub CI ubuntu-24.04 runs the same suite in its `integration` job.
  Windows: **DESIGNED** only. Not AI_REVIEWED by a second agent yet, not HUMAN_REVIEWED.

## 1. API

```go
d := &sandbox.Docker{Prefix: "bb-sbx", InitBinary: ".../bbinit", RelayBinary: ".../bbfwd",
    BrokerTarget: "192.168.5.2:56710" /* macOS+Colima; docker0 gateway on Linux */}
b := sandbox.NewBroker(supervisor /* Authorizer */, sandbox.Route{Name: "api", Base: u, Secret: s, Capability: "cap-1"})
tok, _ := sandbox.NewSessionToken(); b.Serve(listener, tok)
res, err := d.Run(ctx, sandbox.Policy{Workspace: ws, ReadOnly: mounts, Env: env, Limits: lim},
    sandbox.Workload{Argv: []string{"/opt/agent/bin/agent"}}, tok)
```

- `Policy.Validate` refuses:
  - credential-like env names (`*TOKEN*`, `*SECRET*`, `*API_KEY*`, `AWS_*`, `SSH_*`, proxies, …);
  - mounts of sockets, devices or FIFOs, of `.ssh`/`.aws`/`.gnupg`/`.docker`/… or `/etc`, `/run`,
    `/proc`, `/sys`, `/dev`;
  - the home directory or `/` as the workspace;
  - a read-only mount that contains the workspace;
  - targets on `/work`, `/run/bb`, `/proc`, `/sys`, `/dev`;
  - any unset limit.
- `ReadWorkspaceFile` is how the host reads agent output. It uses `os.Root`, so it never follows a
  symlink or `..` out of the workspace (confused-deputy defence).
- `Authorizer` matches the Supervisor's `Verify(capability, operation, resource) error`. `AllowList` is
  the static implementation used by the tests.

## 2. Layers, and who enforces them

None of the restrictions is enforced by the agent.

| Layer | Enforced by | Restriction |
|---|---|---|
| L0 Hypervisor (macOS) | Virtualization.framework (Colima `vmType: vz`) | agent code runs on the VM's Linux kernel, never the macOS kernel |
| L1 Namespaces | Linux kernel via the engine (runc) | `--network none` (lo only), `--ipc none`, private PID/mount/UTS/cgroup namespaces |
| L2 Filesystem | engine + kernel | empty image, read-only root, only policy bind mounts; `/tmp` tmpfs `noexec,nosuid,nodev` with a size limit; broker socket dir read-only |
| L3 Privilege | engine + kernel | uid 65534, `CapEff=CapBnd=0`, `NoNewPrivs=1`, seccomp filter mode 2 (engine default profile), AppArmor `docker-default` |
| L4 Resources | cgroup v2 + rlimits + launcher | pids, memory (no swap), CPU quota, `nofile`, `fsize`, `core=0`, wall-clock timeout (`docker kill`) |
| L5 Landlock | kernel, applied by `bbinit` before the agent's first instruction | FS: read+exec on declared paths, rw on `/work` `/tmp`; TCP bind/connect denied (ABI ≥ 4); abstract-socket + signal scoping (ABI ≥ 6); refuses to start without Landlock |
| L6 Egress | `bbfwd` (separate container, uid 65533) + `Broker` (launcher host) | only `/run/bb/proxy.sock`; the relay dials one fixed address with a per-session token; the broker applies route allowlist + `Authorizer` + credential injection + reflection block; no CONNECT; no redirects followed |

## 3. Per-platform guarantees

### macOS (tested on this Mac: Apple silicon, macOS 26, Colima, `vz` + virtiofs, Ubuntu 24.04 guest, kernel 6.8, Docker 29.5.2, Landlock ABI 4)
- **Guaranteed by test:** everything in §4 under "macOS".
- **The boundary is the VM plus the container.** Seatbelt is not used for the agent at all.
- **Limit: the VM is shared.** Colima's default VM mounts the user's home read-write and runs other
  containers too. A container escape (kernel bug) yields VM root, and with it the home share. That is
  the user's own data, not a credential the broker holds (secrets never enter the VM).
  - Production needs a **dedicated VM profile** that mounts only the workspace root and runs nothing
    else.
  - That profile is not tested here: making one creates a second VM. This needs a human decision.
- **Limit: bind sources must be inside a VM-shared path.** The launcher uses `--mount`, which fails
  closed (`bind source path does not exist`) when they are not, so it never silently mounts an empty
  directory.

### Linux (tested on the Colima VM's Ubuntu 24.04 kernel 6.8, as a native engine host; CI ubuntu-24.04 runs the same test)
- **Guaranteed by test:** the same matrix as macOS. The broker listens on the `docker0` gateway, and
  the relay dials that gateway IP.
- **Limit: root-ful engine.** A container escape is host root. Mitigations, DESIGNED only:
  - rootless Docker/Podman or `userns-remap`;
  - gVisor (`Docker.OCIRuntime = "runsc"`);
  - a microVM (Firecracker/Kata).
- **Limit: Landlock coverage depends on the kernel's ABI.**
  - On kernel 6.8 (ABI 4) there is no abstract-socket or signal scoping. Namespaces still cover these
    (tested).
  - UDP is not covered by Landlock at ABI ≤ 6. `--network none` covers it (M1 shows the dependency).

### Windows (DESIGNED only; nothing executed on Windows)
- Plan (ADR-0012 §Windows):
  - Hyper-V isolated containers or a WSL2 VM running the same Linux path;
  - for native helpers: AppContainer/LPAC + a WFP filter + a Job Object.
- The Go package compiles for `GOOS=windows`. That is all that is claimed.

## 4. What was tested where

Tests: 45 adversarial cases, 1 host-side symlink test and 17 mutation rows. Raw output is in the
evidence file.

| Area | Cases (expected) | macOS VM | Linux engine host |
|---|---|---|---|
| Functional | workspace read/write, broker call with injected credential, agent `Authorization` ignored | pass | pass |
| Read outside | sibling dir, `~/.ssh/id_ed25519`, home listing, `..`, `/etc/hostname` (Landlock) → denied | pass | pass |
| Write outside | `/`, read-only mount, host path → denied | pass | pass |
| Escape tricks | symlink to host path, hard link across mounts (EXDEV), `mount`, `unshare(USER\|NS)`, `chroot` → denied; host-side read of planted abs/rel links → refused | pass | pass |
| IPC | replace broker socket, `/var/run/docker.sock`, host ssh-agent socket, abstract socket in the engine host netns → denied | pass | pass |
| Processes | `/proc` shows only the sandbox's own PIDs; signal/ptrace a same-uid process outside → ESRCH | pass | pass |
| Env | no launcher env, no session token, no credential (leak oracle over output, audit, workspace) | pass | pass |
| Network bypass | broker TCP port directly, host listener, IPv4, IPv6, UDP to 8.8.8.8:53, DNS lookup, loopback TCP (Landlock) → denied | pass | pass |
| Broker | not allowlisted, capability denied, `//host` smuggle, `../` prefix escape, credential reflection, redirect, CONNECT → denied | pass | pass |
| Resources | fork bomb (pids 64), 600 MiB with a 256 MiB limit → OOM kill, `/tmp` fill → ENOSPC, 100 MiB file with a 64 MiB fsize limit → EFBIG, sleep past the timeout → killed | pass | pass |

## 5. Known gaps (not claimed)
- **Covert channels and allowed-destination exfiltration.**
  - Timing and CPU/memory pressure are not addressed.
  - Content sent to an allowlisted route is not inspected.
- **HTTPS egress.** The broker speaks plain HTTP to the agent and has no CONNECT allowlist or TLS
  termination. Agents that only speak `HTTPS_PROXY` (Claude Code, Codex) need this; DESIGNED in
  agent-isolation.md §6.1.
- **The engine's default seccomp profile** is used, not a BLACKBOX-specific allowlist. ptrace of the
  agent's own children is allowed (same sandbox).
- **The workspace bind mount has no disk quota.** Only single-file size (`fsize`) is limited. A dedicated
  volume or XFS project quota is needed for that.
- **The relay runs on the bridge network**, so a compromise of `bbfwd` itself has general egress. It is
  trusted code with a fixed target, read-only and with no capabilities, but it is a second component to
  review.
- **Engine trust.** Anyone who controls the Docker socket controls every sandbox. The launcher must run
  as a user that the agent's tools cannot impersonate.
- **gVisor / rootless / dedicated VM**: not tested.
