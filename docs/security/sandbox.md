# Agent sandbox: guarantees and limits per platform (SANDBOX, workstream G)

- Code: `services/sandbox` (launcher, broker, policy), `services/sandbox/cmd/bbinit` (Landlock init),
  `services/sandbox/cmd/bbfwd` (broker relay), `services/sandbox/internal/probe` (test-only attacker).
- Decision record: [ADR-0012](../adr/0012-agent-sandbox.md). Research: [agent-isolation.md](agent-isolation.md).
- Evidence and raw output: [docs/work/evidence/SANDBOX.md](../work/evidence/SANDBOX.md).
- Status: **ADVERSARIAL_TESTED** on macOS (Colima VM) and on a Linux engine host (the same VM's
  Ubuntu kernel, used directly). GitHub CI ubuntu-24.04 runs the same suite in its `integration` job.
  Windows: **DESIGNED** only. AI_REVIEWED once by an independent reviewer (PR #23 at 9863d33). The
  9 findings are fixed in round 2 (§6). A re-review found 2 of them partial; round 3 (§7) completes
  them. Not HUMAN_REVIEWED.

## 1. API

```go
d := &sandbox.Docker{Prefix: "bb-sbx", InitBinary: ".../bbinit", RelayBinary: ".../bbfwd",
    BrokerTarget: "192.168.5.2:56710" /* macOS+Colima; docker0 gateway on Linux */,
    Roots: sandbox.Roots{Workspace: []string{sandboxWorkspaces}, ReadOnly: []string{sandboxTools}}}
b := sandbox.NewBroker(supervisor /* Authorizer */, sandbox.Route{Name: "api", Base: u, Secret: s, Capability: "cap-1"})
tok, _ := sandbox.NewSessionToken(); err := b.Serve(listener, tok) // refuses an empty token or a second Serve
res, err := d.Run(ctx, sandbox.Policy{Workspace: ws, ReadOnly: mounts, Env: env, Limits: lim},
    sandbox.Workload{Argv: []string{"/opt/agent/bin/agent"}}, tok)
```

- `Policy.Validate(roots)` is an **allowlist**. Host paths are accepted only strictly inside a
  configured root: the workspace under `Roots.Workspace`, read-only mounts under `Roots.ReadOnly`.
  Within that rule it refuses:
  - roots that are too broad: `/`, `/tmp`, `os.TempDir()`, home, `/Users`, `/home`, `/var`, `/etc`,
    `/var/lib/docker`, `/Volumes`;
  - any symlink in a path component below the root (Lstat walk);
  - sensitive components, compared case-insensitively because APFS is case-insensitive: `.ssh`,
    `.config`, `Library`, `.claude`, `.colima`, shell history files, …;
  - mounted trees that contain a socket, device or FIFO anywhere below them, with a bounded scan of
    100 000 entries (a larger tree is refused). A Unix socket inode inside a bind mount is
    connectable from the sandbox.
  - a read-only mount inside, or containing, the workspace;
  - mount targets on `/work`, `/run/bb`, `/proc`, `/sys`, `/dev`;
  - credential-like env names and well-known credential value formats (`ghp_`, `sk-`, `AKIA`, JWT,
    PEM, …). This is a heuristic: other names and formats pass. The control is that the env is built
    from scratch and credentials are injected by the broker.
  - any unset limit.
- `Run` also validates the binaries it mounts (`bbinit`, `bbfwd`). Each must be:
  - an absolute path without symlinks;
  - a regular file owned by the launcher's uid and not group- or world-writable;
  - outside every workspace root;
  - under parent directories that are each owned by the launcher or root and not writable by
    group/others, unless sticky (like `/tmp`).
- `Run` validates again right before the agent container is created, and refuses if anything changed.
- **Images:**
  - `bbinit` is always forced as the entrypoint (`--entrypoint`), and `--no-healthcheck` is set.
  - An image whose config sets user, env, entrypoint, volumes, healthcheck, onbuild or shell is
    refused.
  - The default empty image must be exactly the single empty layer
    (`sha256:5f70bf18…`), so an image planted under its tag is refused.
  - Containers are started by the **image ID** returned by the same inspect that was checked, never
    by tag. Re-pointing a tag after the check therefore cannot substitute another image.
- `ReadWorkspaceFile` is how the host reads agent output. It uses `os.Root`, so it never follows a
  symlink or `..` out of the workspace. It opens with `O_NONBLOCK`, requires a regular file (fstat),
  and caps reads at 64 MiB.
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
| L5 Landlock | kernel, applied by `bbinit` (forced entrypoint) before the agent's first instruction | FS: read+exec on declared paths, rw on `/work` `/tmp`. TCP bind/connect denied (ABI ≥ 4). Abstract-socket + signal scoping (ABI ≥ 6). Refuses to start below ABI 4 unless `Docker.AllowLandlockBelowABI4` is set |
| L6 Egress | `bbfwd` (separate container, uid 65533) + `Broker` (launcher host) | only `/run/bb/proxy.sock`. Relay: dials one fixed address and prefixes a per-session token, passed via environment and never in argv. Broker: route allowlist + `Authorizer` over method and path+canonical query, credential injection, best-effort reflection detection, `Accept-Encoding: identity` with encoded responses refused, no CONNECT, no redirects followed, request and response capped at 1 MiB (413/502), `\`/`%5C` paths refused. Server: per-connection handshake (2 s), read/write/idle timeouts, 8 KiB header cap, bounded JSON audit ring (1024 entries, 200-byte fields, control characters escaped) |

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
- The Go package compiles for `GOOS=windows`, and `Docker.Run` refuses to start there
  (`TestRunRefusesOnWindows`). That is all that is claimed.

## 4. What was tested where

Tests:
- 45 adversarial cases;
- 1 host-side symlink test;
- 1 hostile-image test (5 hostile configs, an unconfined-entrypoint control, a layered row, a tampered
  empty image);
- 19 mutation rows;
- the unit tests for the round-2 review fixes.

Raw output is in the evidence file.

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
| Images | entrypoint/env/user/volume/onbuild configs refused; tampered empty image refused; with the check skipped and `--entrypoint` removed, the hostile entrypoint runs unconfined (control) | pass | pass |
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
- **Check-then-mount race (residual TOCTOU).** Validation (including the Lstat walk) runs twice, the
  second time just before `docker run`. A process running as the launcher's user could still swap a
  path component between that check and runc's bind mount. Roots must therefore be directories that
  only the launcher writes. `openat2`/fd-based mounts are not available through the Docker CLI.
- **Host-side hazards of agent-written trees.** Beyond `ReadWorkspaceFile`, any host tool run on the
  workspace can be steered by files the agent wrote:
  - git hooks, `core.fsmonitor`, `core.sshCommand` and other config in `.git/`;
  - `.envrc` (direnv), editor and IDE settings;
  - `Makefile` / `package.json` scripts, `.npmrc`.
  The launcher must never run such tools on a workspace without treating it as untrusted, for example
  `git -c core.hooksPath=/dev/null -c core.fsmonitor=false`, or doing it inside another sandbox.
- **Reflection detection is best-effort.** It covers raw, "Bearer "+secret, hex (any case),
  URL-escaped, and base64 (both alphabets, padded or not, all 3 alignments), also after undoing JSON
  `\u`, HTML entities and URL escaping. A split, hashed, encrypted or otherwise transformed secret
  passes. The real control is least-privilege, short-lived credentials.
- **Env screening is heuristic** (names and a few value formats).

## 5a. Broker pending-handshake surface (DoS)
- **Who can connect:** the broker's TCP port must be reachable from the relay's network. On macOS
  that means through Lima's forwarder to the host's loopback; on Linux, from the docker bridge. Any
  process there can open connections. Only one that knows the session token gets past the handshake.
- **Admission:**
  - `Broker.Sources`, when set, closes connections from other addresses before any handshake. The
    tests set loopback on macOS and the bridge subnet on Linux.
  - At most 16 connections per source may be pending; a 17th evicts that source's oldest.
  - At most 64 may be pending in total; when full, the oldest pending connection is evicted, not the
    new one.
  - Each handshake has a 2 s read deadline.
- **Why the relay still gets through:** it writes its preamble immediately on connect. To evict it,
  an attacker must open more than 64 new connections in the short window between the relay's connect
  and the broker's first read. A missed attempt fails the agent's request, and a retry then works.
- **Tested:**
  - 100 silent connections (unit), and 192 from the launcher host while the sandboxed relay makes a
    brokered call (integration, both platforms).
  - Which mechanism contained the integration flood depends on the source address the platform
    presents:
    - macOS: all from 127.0.0.1, the same source as the relay; contained by eviction (177 evicted).
    - Linux engine host: the host's connections reached the broker from 192.168.5.1 (Colima's NAT),
      outside `Sources` = the bridge subnet; contained by `Sources` (192 refused).
  - The unit test exercises eviction on both platforms.
  - Restoring the reported behaviour (close new connections when full, no per-source cap) makes the
    integration test fail with `relay locked out by the flood`.
- **Residual:**
  - **On macOS every connection from the VM arrives from 127.0.0.1**, including the relay's, so the
    per-source cap and `Sources` cannot tell a VM-local attacker from the relay. Only evict-oldest
    protects the relay there.
  - A sustained flood faster than the relay's connect-to-first-read window can still delay or fail
    individual requests; that is a bounded denial of service, not a bypass.
  - On Linux, `Sources` = the bridge subnet still includes other containers on that bridge. A
    per-sandbox network, or the relay's exact IP, would narrow it (DESIGNED).
  - A future relay authentication over a Unix socket or vsock would remove the TCP surface (DESIGNED).

## 6. AI review round 2 (independent reviewer, PR #23 at 9863d33)
| # | Finding | Fix | Test |
|---|---|---|---|
| 1 | custom image ENTRYPOINT/HEALTHCHECK/ENV act before or outside bbinit; existing empty-image tag trusted | `--entrypoint` bbinit, `--no-healthcheck`, image-config refusal, empty image verified by layer digest | `TestHostileImages`, `TestAgentAndRelayArgs` |
| 2 | audit unbounded; agent-controlled fields forge lines | bounded ring of JSON records, 200-byte fields, `MaxHeaderBytes` 8 KiB | `TestBrokerAuditBoundedAndEscaped` |
| 3 | exact, case-sensitive denylist; root-only socket check | allowlist roots, case-insensitive names, bounded content scan | `TestPolicyAllowlistRoots`, `TestPolicyRejectsHostIPCAndBadMounts`, `TestPolicyRejectsNestedFIFO` |
| 4 | symlink planted earlier; check-then-mount race; unchecked binaries | Lstat walk, re-validation before run, `validateBinary`; residual race documented | `TestPolicyRejectsSymlinkComponents`, `TestValidateBinary` |
| 5 | reflection bypasses; query not authorized; `*` without segment boundary | identity encoding + refusal, wider encodings + normalisation, canonical query in resource, `/*` only | `TestBrokerAuthorizerQueryAndReflection`, `TestAllowList` |
| 6 | session token in docker argv | `--env BB_SESSION` + CLI environment | `TestAgentAndRelayArgs` |
| 7 | serial handshake stall; no timeouts; empty token; double Serve | per-connection handshake, timeouts, errors | `TestBrokerStalledHandshakeDoesNotBlock`, `TestBrokerServeGuards` |
| 8 | `ReadWorkspaceFile` blocks on FIFO | `O_NONBLOCK` + fstat regular + 64 MiB cap; hazards documented | `TestReadWorkspaceFileFIFO` |
| 9 | silent truncation, `\`, ro mount in workspace, min Landlock ABI, kill hang, env names only | 413, 400 `bad_path`, refusal, `--min-abi 4` default, bounded wait, value patterns | covered in the tests above; min-ABI is DESIGNED-tested only (both kernels have ABI ≥ 4) |

## 7. AI review round 3 (re-review of #25 at 825a1b6: findings 4 and 7 partial)
| Item | Fix | Test |
|---|---|---|
| 7 (M) 64 silent connections lock out the relay | evict-oldest instead of close-new, per-source cap 16, `Broker.Sources` allowlist (§5a) | `TestBrokerHandshakeFloodDoesNotLockOut`, `TestBrokerSourcesAllowlist`, integration `TestBrokerFloodWhileRelayWorks` |
| reflection `\/` | `\/`→`/` normalisation | `json-slash` case in `TestBrokerAuthorizerQueryAndReflection` |
| `%3F`/`%23` in path | decoded `?` or `#` refused (400 `bad_path`) | same test |
| needles per request | computed once per `Secret` (`sync.Once`) | `TestSecretNeedlesComputedOnce` |
| 4 binary parents | parents owned by launcher/root, not group/world-writable unless sticky | `TestValidateBinary` (world-, group-writable, sticky, plain) |
| 4 image by tag | run by checked image ID | `TestAgentAndRelayArgs` |
