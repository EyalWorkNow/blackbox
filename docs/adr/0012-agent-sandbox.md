# ADR-0012: Agent sandbox (Protected Workspace launcher)

- Status: proposed
- Date: 2026-11-29
- Deciders: SEC lead + platform owner (human approval required: security-relevant)
- Tasks: SANDBOX / AGENT (workstream G), builds on AGENT-SBX-01 (PR #13)

## Context
The master directive (§4, §7) requires that agents run outside the trust boundary of the security
components, that isolation stops an agent from bypassing a broker, and that the agent never enforces
its own restrictions. It also says deprecated macOS Seatbelt (`sandbox-exec`) must not be the only
boundary. The AGENT-SBX-01 prototype showed a Seatbelt/bwrap launcher with a Unix-socket Network
broker. The research in `docs/security/agent-isolation.md` recommends a Linux guest on macOS and
namespaces + seccomp + Landlock on Linux.

## Decision
1. **Primary boundary = an OCI container on a Linux kernel, launched by `services/sandbox`.**
   - Linux: the local Docker-compatible engine.
   - macOS: the engine inside a lightweight Linux VM (Apple Virtualization.framework, via Colima/Lima,
     `vmType: vz`). Agent code never runs on the macOS kernel.
   - Windows: design only (§Windows below). Nothing is implemented or run on Windows.
2. **Every sandbox gets, from the launcher (never from the agent):**
   - `--network none` (loopback only), `--ipc none`, a private PID and cgroup namespace;
   - a read-only root filesystem from an *empty* image, plus only the policy's bind mounts:
     the workspace read-write at `/work`, declared paths read-only, a size-limited `noexec` `/tmp`;
   - uid 65534, `--cap-drop ALL`, `no-new-privileges`, the engine's default seccomp profile and AppArmor
     profile where the engine host has AppArmor;
   - cgroup v2 limits (pids, memory with swap disabled, CPU quota), `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, no
     core dumps, and a wall-clock limit enforced by the launcher (`docker kill`);
   - an environment built from scratch. `Policy.Validate` refuses credential-like variable names and
     value formats (a heuristic);
   - host paths only from an **allowlist of roots** configured by the launcher. There are no symlink
     components and no sensitive names (case-insensitive). Mounted trees containing sockets, devices or
     FIFOs are refused. Validation runs twice, the second time just before `docker run`;
   - `bbinit` forced as the entrypoint, `--no-healthcheck`, and an image config that must be empty
     (no user, env, entrypoint, volumes, healthcheck, onbuild or shell). The default empty image is
     verified by its layer digest.
3. **Second layer inside the container: `cmd/bbinit`.** It is mounted read-only, runs as PID 1,
   applies Landlock and then execs the agent:
   - Landlock filesystem rules: read+exec on the declared paths, read-write on `/work` and `/tmp`;
   - all TCP bind/connect denied (ABI ≥ 4);
   - abstract-socket and signal scoping (ABI ≥ 6).
   If Landlock is unavailable, or its ABI is below 4, it refuses to start the agent (fail closed). The
   explicit opt-out is `AllowLandlockBelowABI4`.
4. **The only way out is the Network broker:**
   - The agent sees one Unix socket, `/run/bb/proxy.sock`, in a tmpfs volume that is read-only to it.
   - The socket is served by `cmd/bbfwd`. That relay runs in a separate container as a different uid,
     and relays to one fixed broker address. It prefixes every connection with a per-session token
     (`BB-SESSION`), so other processes that can reach the broker port cannot use it.
   - The broker (`Broker`) runs on the launcher host. It selects a route by host name only and builds
     the target from policy. It asks `Authorizer.Verify(capability, operation, resource)` before every
     request; a nil Authorizer denies all. It injects the route credential, strips credentials the
     agent supplies, does not follow redirects, and refuses responses that reflect the credential.
     There are no CONNECT tunnels.
   - Reflection detection is **best-effort** (several encodings and normalisations). Compressed
     responses are refused.
   - The Authorizer resource includes the canonical query.
   - The audit is a bounded ring of escaped JSON records.
5. **`Authorizer` is a local interface** matching the Security Supervisor's
   `Verify(capability, operation, resource) error` (branch `supervisor/core`, not imported). `AllowList`
   is a static implementation for tests and development.
6. **Seatbelt is not a boundary in the product.**
   - The prototype's Seatbelt launcher stays in `prototypes/agent-sandbox` as research.
   - The product has no Seatbelt-only mode. Seatbelt may later wrap macOS-native helper processes as an
     *additional* layer (DESIGNED, not implemented).
7. **Optional stronger runtime.** `Docker.OCIRuntime` (e.g. `runsc`, gVisor) puts a user-space kernel
   between the agent and the host kernel. This is DESIGNED only: it was not installed or tested here.

## Alternatives considered
- **bwrap on the host (prototype path)**:
  - It is a good Linux layer but gives nothing on macOS.
  - On Ubuntu ≥ 24.04 it needs an AppArmor userns profile.
  - Lost to the container runtime because one code path then covers Linux and the macOS VM, and cgroup
    limits come for free.
  - It remains a valid future Linux backend.
- **Seatbelt (`sandbox-exec`) as the macOS boundary**: deprecated and undocumented. The directive forbids
  it as the sole boundary.
- **A dedicated VM per sandbox (Firecracker, or vfkit directly)**:
  - It gives a stronger blast radius.
  - Firecracker needs KVM, which is not available inside the macOS VM without nested virtualization.
  - Deferred: revisit when we need a high-assurance tier.
- **Broker as a sidecar inside the VM**: it would put the credential inside the VM. Lost, because then a
  VM-level escape gets the secrets.

## Consequences
- **Positive:**
  - One launcher and one adversarial suite for Linux and the macOS VM.
  - Isolation is enforced entirely by the kernel, the engine and the hypervisor; the agent's cooperation
    is never needed.
- **Negative:**
  - It needs a container engine. On macOS it also needs a VM (memory and start-up cost: about 1.5–3 s
    per sandbox here, which includes starting the relay).
  - A root-ful engine means a container escape becomes VM root (macOS) or host root (Linux). Rootless
    or userns-remap engines, and gVisor, reduce this. Not done yet.
  - Colima's default VM shares the user's whole home directory read-write. A VM-level escape therefore
    reaches it. Production needs a dedicated VM profile that mounts only the workspace root.
- **Revisit if:**
  - Landlock UDP rules land in the engine kernels we support (we would add them);
  - a per-sandbox microVM becomes cheap on macOS;
  - the engine's default seccomp profile is judged too wide (we would ship our own).

## Windows (design only, nothing run)
- **Preferred: Hyper-V isolated containers or a WSL2 utility VM** running the same Linux container path.
  The boundary is the hypervisor.
- **Fallback for native tools:**
  - an AppContainer/LPAC process without the `internetClient` capability, and a WFP filter so that the
    AppContainer SID may reach only the broker's named pipe or port;
  - a Job Object for limits and kill-on-close (a Job Object alone is not isolation);
  - ACLs granting the AppContainer SID only the workspace.
- **Windows Sandbox** is single-instance and interactive. It is not suitable for automated sessions.
- The `services/sandbox` package compiles on Windows, and CI runs its unit tests there. `Docker.Run`
  refuses to start on Windows (`TestRunRefusesOnWindows`), because its path, owner and permission
  checks are POSIX-only. No Windows isolation backend exists.

## Verification
- `services/sandbox/sandbox_integration_test.go`:
  - `TestSandboxAdversarial`: 45 cases;
  - `TestHostSideSymlinkConfusedDeputy`;
  - `TestSandboxMutations`: every key restriction removed in turn, and the matching attack then
    succeeds.
- Unit tests in `sandbox_test.go` cover the policy, the Authorizer, the session preamble and reflection.
- Evidence: `docs/work/evidence/SANDBOX.md`. Guarantees and limits: `docs/security/sandbox.md`.
