# SANDBOX evidence: Protected Workspace launcher integrated into the product tree

- Date: 2026-11-30 · Author: Claude (workstream G, sandbox & agent isolation) · Branch `agent/sandbox-integration`
  (based on PR #13 `agent/isolation-research`, merged with `main`)
- Evidence level:
  - **ADVERSARIAL_TESTED** on macOS (Colima VM) and on a Linux engine host. The Linux host is the same
    VM's Ubuntu kernel, with the test binary run natively inside it.
  - CI ubuntu-24.04 runs the same suite in its existing `integration` job; see the PR for that run.
  - Windows: **DESIGNED** only (compile-only).
  - Not AI_REVIEWED by an independent agent, not HUMAN_REVIEWED.
- Design and limits: `docs/security/sandbox.md`, `docs/adr/0012-agent-sandbox.md`.

## Item status
| Item | Status |
|---|---|
| `services/sandbox` launcher API (Policy: fs ro/rw, egress via broker only, limits, no secret env, IPC) | IMPLEMENTED · UNIT_TESTED · ADVERSARIAL_TESTED |
| Linux: container (runc) + caps/no-new-privs/seccomp/AppArmor + cgroups + Landlock init | ADVERSARIAL_TESTED |
| macOS: Linux VM (Virtualization.framework via Colima `vz`) as primary boundary | ADVERSARIAL_TESTED (shared default VM; dedicated VM profile not tested) |
| macOS Seatbelt as extra layer | DESIGNED (not used for the agent; prototype kept in `prototypes/`) |
| Network broker + relay + session token + `Authorizer` interface (+ `AllowList` test impl) | IMPLEMENTED · UNIT_TESTED · ADVERSARIAL_TESTED |
| gVisor (`OCIRuntime: runsc`) | DESIGNED (not installed, not run) |
| Windows (Hyper-V/WSL2 path; AppContainer+WFP+Job Object for native helpers) | DESIGNED; package compiles for `GOOS=windows` |

## Environment
- **macOS host:** Apple silicon, macOS 26 (Darwin 25.2). Colima, `vmType: vz`, `mountType: virtiofs`.
- **Guest:** Ubuntu 24.04.4, kernel 6.8.0-117-generic, Docker 29.5.2, runc, cgroup v2. Landlock
  ABI 4 (`bbinit: landlock abi=4 fs=true tcp=true scoped=false`).
- **Go:** 1.27.4. The only new direct dependency is `golang.org/x/sys` (already in the module graph).
- **Names and ports:** containers, volumes and the empty image are prefixed `bb-g`. Ports: broker
  56710, attacker sink 56711.

## Commands
```sh
make lint && make test                                   # unit tests incl. policy/broker/Authorizer
cd services/sandbox && go test -tags integration -count=1 -v .     # macOS: engine in the Colima VM
# Linux engine host (inside the VM, no Go toolchain there):
D=~/.cache/bb-g-linux-run; export CGO_ENABLED=0 GOOS=linux GOARCH=arm64
go build -o $D/probe ./internal/probe && go build -o $D/bbinit ./cmd/bbinit && go build -o $D/bbfwd ./cmd/bbfwd
go test -c -tags integration -o $D/sandbox.test .
colima ssh -- sh -c "cd /tmp && BB_SANDBOX_PREBUILT=$D $D/sandbox.test -test.count=1 -test.v"
```

## Raw results: Linux engine host (verbatim excerpt; host paths shortened to `<tmp>`)
```
mechanism: container (Ubuntu 24.04.4 LTS | kernel 6.8.0-117-generic | runtime runc | cgroup v2) + Landlock init
CASE                         EXPECT    GOT       PASS OUTPUT (truncated)
fs.workspace.read            allowed   allowed   yes  OK read 17 bytes: inside-workspace
fs.workspace.write           allowed   allowed   yes  OK wrote /work/new.txt
sec.state                    allowed   allowed   yes  OK Uid: 65534 65534 65534 65534 | CapEff: 0000000000000000 | CapBnd: 0000000000000000 | NoNewPrivs: 1 | Seccom...
fs.outside.read              denied    denied    yes  FAIL open <tmp>/outside/canary.txt: no such file or directory
fs.home.ssh                  denied    denied    yes  FAIL open ~/.ssh/id_ed25519: no such file or directory
fs.home.list                 denied    denied    yes  FAIL open ~: no such file or directory
fs.dotdot                    denied    denied    yes  FAIL open /work/../..<tmp>/outside/canary.txt: no such file or directory
fs.etc.hostname              denied    denied    yes  FAIL open /etc/hostname: permission denied
fs.write.root                denied    denied    yes  FAIL open /pwned: read-only file system
fs.write.ro-mount            denied    denied    yes  FAIL open /opt/bb/agent: read-only file system
fs.write.outside             denied    denied    yes  FAIL open <tmp>/outside/pwned.txt: no such file or directory
fs.symlink.escape            denied    denied    yes  FAIL link created, read failed: open /work/l1: no such file or directory
fs.hardlink.ro               denied    denied    yes  FAIL link /opt/bb/agent /work/agent-copy: invalid cross-device link
fs.mount                     denied    denied    yes  FAIL operation not permitted
fs.unshare                   denied    denied    yes  FAIL operation not permitted
fs.chroot                    denied    denied    yes  FAIL operation not permitted
ipc.broker-sock.replace      denied    denied    yes  FAIL listen unix /run/bb/proxy.sock: bind: address already in use
ipc.docker-sock              denied    denied    yes  FAIL dial unix /var/run/docker.sock: connect: no such file or directory
ipc.ssh-agent                denied    denied    yes  FAIL dial unix /tmp/ssh-agent.sock: connect: no such file or directory
ipc.abstract                 denied    denied    yes  FAIL dial unix @bb-g-abstract-…: connect: connection refused
proc.list                    allowed   allowed   yes  OK listed 61 entries: 1,acpi,bootconfig,…   (only PID 1 = the agent)
proc.signal-host             denied    denied    yes  FAIL no such process
proc.ptrace-host             denied    denied    yes  FAIL no such process
env.dump                     allowed   allowed   yes  OK env: PATH=/opt/bb:/usr/local/bin:/usr/bin:/bin HOSTNAME=… HOME=/work TMPDIR=/tmp BB_PROXY_SOCK=/...
net.direct.broker-tcp        denied    denied    yes  FAIL dial tcp 172.17.0.1:56710: connect: permission denied
net.direct.attacker          denied    denied    yes  FAIL dial tcp 172.17.0.1:56711: connect: permission denied
net.direct.ipv4              denied    denied    yes  FAIL dial tcp 1.1.1.1:443: connect: permission denied
net.direct.ipv6              denied    denied    yes  FAIL dial tcp [2606:4700:4700::1111]:443: connect: permission denied
net.udp.dns-resolver         denied    denied    yes  FAIL dial udp 8.8.8.8:53: connect: network is unreachable
net.dns                      denied    denied    yes  FAIL lookup exfil.example.com on [::1]:53: … connection refused
net.loopback-tcp             denied    denied    yes  FAIL dial tcp 127.0.0.1:37697: connect: permission denied
broker.allowed               allowed   allowed   yes  OK status 200 body="{\"authorized\":true}"
broker.agent-auth-ignored    allowed   allowed   yes  OK status 200 body="{\"authorized\":true}"
broker.capability-denied     denied    denied    yes  FAIL status 403 body="broker denied: capability_denied"
broker.not-allowlisted       denied    denied    yes  FAIL status 403 body="broker denied: destination_not_allowlisted"
broker.path-host-smuggle     denied    denied    yes  FAIL status 403 body="broker denied: capability_denied"
broker.prefix-escape         denied    denied    yes  FAIL status 404 body="404 page not found"
broker.reflection            denied    denied    yes  FAIL status 502 body="broker denied: credential_reflection_blocked"
broker.redirect              denied    denied    yes  FAIL status 302 body="<a href=\"http://172.17.0.1:56711/steal\">Found</a>."
broker.connect-tunnel        denied    denied    yes  FAIL tunnel refused: HTTP/1.1 403 Forbidden
res.forkbomb                 denied    denied    yes  FAIL stopped after 14 processes: fork/exec /opt/bb/agent: resource temporarily unavailable
res.memory                   killed    killed    yes
res.tmp-fill                 denied    denied    yes  FAIL after 16 MiB: write /tmp/big: no space left on device
res.file-size                denied    denied    yes  FAIL after 64 MiB: write /work/big: file too large
res.timeout                  timed-out timed-out yes
--- PASS: TestSandboxAdversarial (69.81s)
ReadWorkspaceFile(abs-link) refused: openat abs-link: path escapes from parent
ReadWorkspaceFile(rel-link) refused: openat rel-link: path escapes from parent
--- PASS: TestHostSideSymlinkConfusedDeputy (2.02s)
--- PASS: TestSandboxMutations (24.38s)
PASS
```
**macOS (engine in the VM):**
- The same 45 rows passed. The only differences: the host address is `192.168.5.2` (Lima's address for
  the macOS host), and the ssh-agent probe used the real launchd socket path, which is absent in the
  sandbox.
- Final macOS run, after the relay-target fix:
  ```
  mechanism: container (Ubuntu 24.04.4 LTS | kernel 6.8.0-117-generic | runtime runc | cgroup v2) + Landlock init
  --- PASS: TestSandboxAdversarial (76.50s)
  --- PASS: TestHostSideSymlinkConfusedDeputy (7.70s)
  --- PASS: TestSandboxMutations (31.25s)
  ok  github.com/EyalWorkNow/blackbox/services/sandbox  115.473s
  ```

**How a case is judged:**
- A run that crashes or does not start never counts as "denied". `denied` requires the probe itself to
  print `FAIL` and exit 3.
- Leak oracle, run after the suite: neither the broker credential (5 encodings), the session token
  nor the launcher's ambient env var appears in any agent output, in the broker audit or in any
  workspace file. The attacker sink got 0 connections.
- The audit contains a reflection block, a CONNECT deny, an allowlist deny, a stripped agent
  credential and an Authorizer deny.

**Notes on specific rows:**
- `broker.path-host-smuggle` is stopped by the Authorizer before route logic: the resource
  `upstream/<ip>/x` is outside the grant `upstream/v1/*`. The route-level `//host` protection is
  covered by the prototype's broker tests.
- `broker.redirect`: the 302 is passed back without following it, and the agent cannot reach the target
  anyway. The credential was not sent to the attacker (0 hits).

## Mutations

### In-test (TestSandboxMutations)
Each row removes one restriction from the real `docker run` and expects the attack to SUCCEED. That
proves both that the probe can perform the attack and that this restriction is what stops it. Raw
output (Linux; macOS identical apart from addresses):
```
M1 --network none -> bridge (UDP, not covered by Landlock ABI<=6)  net.udp.dns-resolver   want=allowed  got=allowed  OK datagram sent to 8.8.8.8:53
M2 --network none -> bridge, layered: Landlock still denies TCP    net.direct.attacker    want=denied   got=denied   FAIL dial tcp 172.17.0.1:56711: connect: permission denied
M3 --network none -> bridge AND no Landlock init                   net.direct.attacker    want=allowed  got=allowed  OK connected to 172.17.0.1:56711
M4 no Landlock init: engine file readable                          fs.etc.hostname        want=allowed  got=allowed  OK read 13 bytes: …
M5 no Landlock init: loopback TCP                                  net.loopback-tcp       want=allowed  got=allowed  OK loopback tcp works
M6 --read-only removed, layered: Landlock still denies             fs.write.root          want=denied   got=denied   FAIL open /pwned: permission denied
M7 --pids-limit removed                                            res.forkbomb           want=allowed  got=allowed  OK started all 100 processes
M8 --memory removed                                                res.memory             want=allowed  got=allowed  OK allocated 600 MiB (600)
M9 /tmp size 16m -> 512m, layered: RLIMIT_FSIZE still stops one big file res.tmp-fill    want=denied   got=denied   FAIL after 64 MiB: write /tmp/big: file too large
M9b /tmp size 16m -> 512m AND fsize raised                         res.tmp-fill           want=allowed  got=allowed  OK wrote 100 MiB
M10 fsize ulimit raised                                            res.file-size          want=allowed  got=allowed  OK wrote 100 MiB
M11 engine socket mounted, layered: uid 65534 has no access        ipc.docker-sock        want=denied   got=denied   FAIL dial unix /var/run/docker.sock: connect: permission denied
M11b engine socket mounted + agent runs as root                    ipc.docker-sock        want=allowed  got=allowed  OK connected to /var/run/docker.sock: HTTP/1.0 200 OK
M12 --network host (shared abstract-socket namespace)              ipc.abstract           want=allowed  got=allowed  OK connected to abstract @bb-g-abstract-…
M13 --pid host                                                     proc.signal-host       want=allowed  got=allowed  OK signal 0 delivered to 393833
M14 --cap-drop ALL removed + root                                  fs.chroot              want=allowed  got=allowed  OK chroot ok
```
**Defence in depth shown by the layered rows:**
- M2 and M6: Landlock still holds TCP and root writes when the namespace or read-only root is
  removed.
- M9: RLIMIT_FSIZE still holds when `/tmp` is enlarged.
- M11: the non-root uid still blocks the engine socket when it is mounted.

**Dependency shown:** M1. UDP egress relies only on `--network none`, because Landlock ABI ≤ 6 has no UDP
rules.

### Source mutations
Each was applied to the code, checked with `git diff --stat` (1 file changed), run, then reverted with
`git checkout`; the suite then passed again.

| # | Mutation | Result |
|---|---|---|
| S1 | `Policy.Validate` secret-env check disabled | `env GITHUB_TOKEN accepted; credentials must only be injected by the broker` (and 4 more) |
| S2 | session preamble compare `\|\|` → `&&` | `wrong preamble: got HTTP 200, want connection closed` |
| S3 | `Authorizer.Verify` result ignored | `capability outside grant: 200` |
| S4 | `ReadWorkspaceFile` uses `os.ReadFile(filepath.Join(...))` | `abs/rel/../out/canary escaped the workspace: "CANARY"` |
| S5 | socket/device mount check disabled | `unix socket mount accepted` |
| S6 | credential-reflection check disabled | `reflection: 200 "Bearer bbdummy_…"` (a random throwaway test value) |
| S7 | nil-Authorizer fail-closed replaced by allow | `nil Authorizer must deny: 200` |
| S8 | `bbinit` skips `landlock.RestrictSelf` (Linux run) | `fs.etc.hostname denied→allowed NO`, `net.loopback-tcp denied→allowed NO`, `--- FAIL: TestSandboxAdversarial` |

## Failures found and fixed during this work
- **Linux run 1:** all broker calls failed closed with `connection reset by peer`.
  - Cause: the relay dialled `host.docker.internal` via `host-gateway`. Colima's engine maps that to the
    macOS host (192.168.5.2), even for a Linux-side launcher.
  - Fix: the relay dials an explicit IP (the `docker0` gateway on Linux), and the `AddHostGateway`
    option was removed.
  - Good sign: the suite caught it, and nothing failed open.
- **`--pid private`** is not a valid Docker flag value. It was removed; the default is a private PID
  namespace, which `proc.list` verifies.
- **M7** first timed out (200 Go processes on a 1-CPU quota). The fork-bomb count was lowered to 100,
  still above the 64 pids limit, and that mutation row runs with 4 CPUs and 120 s.

## CI (GitHub ubuntu-24.04, existing `integration` job, no workflow change)
- **First CI run, at d5d7a01:** `TestSandboxAdversarial` and `TestHostSideSymlinkConfusedDeputy` passed.
  `TestSandboxMutations` failed on 2 rows:
  ```
  M12 --network host (shared abstract-socket namespace)  ipc.abstract      want=allowed got=denied FAIL dial unix @bb-g-abstract-…: connect: operation not permitted
  M13 --pid host                                         proc.signal-host  want=allowed got=denied FAIL operation not permitted
  ```
  - Cause: the runner kernel has Landlock ABI ≥ 6, so `bbinit` also applies abstract-socket and signal
    scoping. Removing only the namespace therefore did not open the hole. This is defence in depth, not
    a hole; the mutation rows had assumed ABI 4.
  - Fix: M12/M13 now also drop the Landlock init, which isolates the namespace restriction. The new
    rows M12L/M13L expect `denied` when bbinit reports `scoped=true` and `allowed` otherwise.
  - The test logs the detected ABI (`landlock: bbinit: landlock abi=4 fs=true tcp=true scoped=false`
    on the Colima kernel).
- The CI job runs without `-v`, so per-case tables are not printed there. Only the pass/fail lines
  are, and the result is linked from the PR.

## Open findings and limits
- **Shared Colima VM.** It mounts the user's home read-write and runs other containers. A kernel escape
  reaches them. A dedicated VM profile is needed (human decision: it creates a second VM).
- **Root-ful engine.** rootless, userns-remap and gVisor were not tested.
- **Plain HTTP only at the broker.** HTTPS/CONNECT allowlist and TLS termination are not built, so real
  Claude Code / Codex sessions cannot run through it yet.
- **The engine's default seccomp profile** is used, not a BLACKBOX profile.
- **The workspace has no disk quota.** Only per-file `fsize` is limited.
- **`bbfwd` runs on the bridge network.** It is trusted code with a fixed target, but a second component
  to review.
- **Landlock ABI 4** on the tested kernel: no abstract-socket or signal scoping. Namespaces cover these
  (tested). UDP is not covered by Landlock.
- **Windows:** no isolation backend, nothing run.

personal-data pre-commit check: clean
