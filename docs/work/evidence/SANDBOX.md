# SANDBOX evidence: Protected Workspace launcher integrated into the product tree

- Date: 2026-11-30 · Author: Claude (workstream G, sandbox & agent isolation) · Branch `agent/sandbox-integration`
  (based on PR #13 `agent/isolation-research`, merged with `main`)
- Evidence level:
  - **ADVERSARIAL_TESTED** on macOS (Colima VM) and on a Linux engine host. The Linux host is the same
    VM's Ubuntu kernel, with the test binary run natively inside it.
  - CI ubuntu-24.04 runs the same suite in its existing `integration` job; see the PR for that run.
  - Windows: **DESIGNED** only (compile-only).
  - AI_REVIEWED round 1 by an independent reviewer: 9 findings, all fixed (see "AI review round 2").
    Not HUMAN_REVIEWED.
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
| Windows (Hyper-V/WSL2 path; AppContainer+WFP+Job Object for native helpers) | DESIGNED; package compiles for `GOOS=windows`, `Run` refuses there |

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

## AI review round 2: 9 findings fixed
An independent reviewer audited PR #23 at 9863d33. Fixes and tests are listed in
`docs/security/sandbox.md` §6. Every fix has a test that fails without it.

### Raw results after the fixes
macOS (engine in the Colima VM), `go test -tags integration -count=1 -v .`:
```
--- PASS: TestSandboxAdversarial (105.08s)
--- PASS: TestHostSideSymlinkConfusedDeputy (8.75s)
--- PASS: TestSandboxMutations (37.32s)
hostile image (entrypoint|env|user|volume|onbuild) refused: image bb-g-hostile-…:1: config sets user/env/entrypoint/volumes/healthcheck/onbuild/shell; the sandbox image must have an empty config
control (check skipped, --entrypoint removed): OK read 13 bytes: febf9d70e710
layered (check skipped, --entrypoint kept): FAIL open /etc/hostname: permission denied
tampered empty image refused: image bb-g-tamper-empty:1 is not the empty image (layers [sha256:21d4e952…]); refusing it
--- PASS: TestHostileImages (11.29s)
… all 20 unit tests PASS (incl. TestReadWorkspaceFileFIFO, TestPolicyRejectsNestedFIFO)
ok  github.com/EyalWorkNow/blackbox/services/sandbox  162.515s
```
Linux engine host (the test binary run natively in the VM, `BB_SANDBOX_PREBUILT`):
```
--- PASS: TestSandboxAdversarial (160.17s)
--- PASS: TestHostSideSymlinkConfusedDeputy (8.20s)
landlock: bbinit: landlock abi=4 fs=true tcp=true scoped=false
--- PASS: TestSandboxMutations (42.03s)
control (check skipped, --entrypoint removed): OK read 13 bytes: 364561e6244a
layered (check skipped, --entrypoint kept): FAIL open /etc/hostname: permission denied
--- PASS: TestHostileImages (8.25s)
… all unit tests PASS
PASS
```
**CI on the first round-2 head (8c55384):** `integration pass` and `go (ubuntu-24.04) pass`.
Two jobs failed:
- `go (windows-2025)`: `TestPolicyAllowlistRoots` and `TestValidateBinary` assume POSIX paths and
  permission bits.
  - Fix: both tests moved to `sandbox_unix_test.go`.
  - `Run` now refuses on Windows, and a new `TestRunRefusesOnWindows` checks that.
- `secrets` (gitleaks): `leaks found: 2`, rules `generic-api-key` and `aws-access-token`, both in
  `sandbox_test.go:74`.
  - These were fake credential-shaped test values for the env-value check, written as literals.
  - Fix: the values are now assembled at run time; `gitleaks dir` over `services/sandbox` and `docs`
    reports 0 findings.
  - The literals remain in the pushed commit 8c55384. Removing them needs a history rewrite, which I
    may not do. See the PR for the clean-history branch.

### Round-2 source mutations
Each was applied, checked with `git diff --shortstat` (1 file changed), run, and reverted with
`git checkout`. The suite then passed again.

| # | Mutation | Result |
|---|---|---|
| R1 | base64 needles only at alignment 0 | `reflection via b64-blob1 / b64-blob2 not blocked: 200` |
| R1b | alignments 0 and 1 only | `reflection via b64-blob2 not blocked: 200` |
| R2 | Content-Encoding refusal removed | `compressed response passed through: 200` |
| R3 | HTML-entity normalisation removed | `reflection via html not blocked: 200` |
| R4 | AllowList `*` matches any prefix | `Verify(cap3 GET api/v2-admin) = <nil>, want ok=false` |
| R5 | query left out of the Authorizer resource | `exact query grant: 403`, `upstream never received the granted request` |
| R6 | audit ring removed | `audit has 1076 entries, want the ring size 1024` |
| R7 | audit field caps removed | `audit line not a bounded single JSON object: len=5065` |
| R8 | handshake inline instead of per-connection | `TestBrokerStalledHandshakeDoesNotBlock` FAIL (5 s) |
| R9 | empty token accepted | `Serve with an empty token accepted (would admit any client)` |
| R10 | double Serve allowed | `second Serve accepted (would replace the running server)` |
| R11 | 413 check removed | `oversized body: 200` |
| R12 | backslash check removed | `backslash path http://up/v1/a\b: 200`, `…a%5Cb: 200` |
| P1 | Lstat symlink check off | `workspace through a symlink component accepted` |
| P2 | case-sensitive name compare | `workspace below .SSH accepted`, `workspace below .Config accepted` |
| P3 | content scan only at the mount root | `directory containing a nested unix socket accepted`, `workspace containing a FIFO accepted` |
| P4 | too-broad-root check off | `root / accepted`, `root /tmp accepted` |
| P5 | outside-root path passed through | `workspace outside every root accepted`, `workspace equal to its root accepted` |
| P6 | read-only mount inside the workspace allowed | `read-only mount inside the workspace accepted` |
| P7 | env value patterns off | `env value ghp_01… accepted`, `env value sk-ant… accepted` |
| P8 | binary permission check off | `group-writable binary accepted` |
| P9 | binary symlink check weakened (`\|\|`→`&&`) | `symlinked directory binary accepted` (the test gained this case after the first P9 run survived: a direct symlink was still refused by the regular-file check) |
| P10 | `O_NONBLOCK` removed | `ReadWorkspaceFile blocked on a FIFO` |
| P11 | regular-file check after open removed | `FIFO read as a file` |
| D1 | `--no-healthcheck --entrypoint bbinit` removed | `bbinit is not forced as the entrypoint` |
| D2 | `BB_SESSION=<value>` in argv | `session token value in docker argv` |
| I1 (Linux, integration) | image-config check: user and env terms off | `hostile image (env) accepted`, `hostile image (user) accepted` |
| I2 (Linux, integration) | empty-image layer check off | `tampered empty image accepted: <nil>` |

**Test changes made because a mutation survived:**
- R1 first survived: the old blob was byte-aligned. The blobs are now at offsets 7 and 8.
- R2 first survived: Go's gzip stores a 72-byte payload verbatim, so the plain secret was still
  visible to the scan. The payload is now compressible.
- R5 first hung the test. It now has a 2 s timeout.

**Not mutation-tested:**
- The second Validate just before `docker run`. It needs a race to be deterministic, and it is only
  a narrowing of the TOCTOU window, which is documented as residual.
- The bounded wait after a failed `docker kill`. It needs an engine that ignores kill.
- `--min-abi 4`. Both kernels used have ABI ≥ 4. The refusal path was not exercised on a real
  ABI < 4 kernel.

## AI review round 3 (re-review of #25 at 825a1b6: findings 4 and 7 partial)
Fixes are listed in `docs/security/sandbox.md` §5a and §7.

### Raw results
macOS VM path, `go test -tags integration -count=1 -v .`:
```
--- PASS: TestSandboxAdversarial (44.54s)
--- PASS: TestHostSideSymlinkConfusedDeputy (3.62s)
--- PASS: TestSandboxMutations (16.18s)
--- PASS: TestHostileImages (5.17s)
broker sources [127.0.0.0/8]; holding 192 silent connections from 127.0.0.1:49863; evicted so far=176
relay under flood: OK status 200 body="{\"authorized\":true}"; flood connections evicted=177, refused by Broker.Sources=0
--- PASS: TestBrokerFloodWhileRelayWorks (2.56s)
ok  github.com/EyalWorkNow/blackbox/services/sandbox  72.343s        (28 PASS, 0 FAIL)
```
Linux engine host (test binary inside the Colima VM):
```
--- PASS: TestSandboxAdversarial (86.54s)
--- PASS: TestHostSideSymlinkConfusedDeputy (3.54s)
landlock: bbinit: landlock abi=4 fs=true tcp=true scoped=false
--- PASS: TestSandboxMutations (25.90s)
--- PASS: TestHostileImages (7.45s)
broker sources [172.17.0.0/16]; holding 192 silent connections from 172.17.0.1:36084; evicted so far=0
relay under flood: OK status 200 body="{\"authorized\":true}"; flood connections evicted=0, refused by Broker.Sources=192
--- PASS: TestBrokerFloodWhileRelayWorks (2.47s)
PASS                                                                (28 PASS, 0 FAIL)
```
**Findings during the round:**
- **The new parent-directory check refused the test environment itself on the Linux VM.**
  - Cause: the VM's umask is 002, so `t.TempDir()` is group-writable.
  - That refusal is correct. The fix was in the test environment (chmod 0755 on the base and binary
    directories), not in the check.
- **Linux shows `evicted=0` under the flood.** The host's flood connections reach the broker from
  192.168.5.1 (Colima's NAT), not 172.17.0.1, so `Broker.Sources` refused all 192 before any handshake.
  - The test now asserts that evicted + refused ≥ the number of silent connections minus 64.
  - On macOS the same test is contained by eviction instead.

### Round-3 source mutations
Each was applied, checked with `git diff --shortstat`, run, and reverted with `git checkout`.

| # | Mutation | Result |
|---|---|---|
| F1 | per-source cap closes the new connection (old behaviour) | `valid client locked out by 100 stalled connections: 0` |
| F2 | per-source cap removed | `only 37 pending handshakes evicted; one source may hold at most 16` |
| F3 (macOS, integration) | reported behaviour restored: no per-source cap, close-new when full | `relay locked out by the flood: denied … EOF`, `--- FAIL: TestBrokerFloodWhileRelayWorks` |
| F4 | `Sources` check off | `Sources=10.0.0.0/8: got 200, want 0` |
| F5 | `\/` normalisation off | `reflection via json-slash not blocked: 200` |
| F6 | decoded `?`/`#` allowed | `…a%3Fadmin=1: 200`, `…a%23frag: 200` |
| F7 | needles recomputed per call | `needles are recomputed on every call` |
| F8 | parent-directory permission check off | `parent world-writable: err=<nil>`, `parent group-writable: err=<nil>` |
| F9 / F9b | agent / relay started by tag | `bbinit is not forced as the entrypoint of the checked image ID`, `images must be run by checked ID, never by tag` |

## Broker crash found by CI after merging main (run 46377169386, go windows-2025)
- **Symptom:** `panic: runtime error: invalid memory address or nil pointer dereference … net/http.(*conn).serve server.go:1954`.
  It occurred 3 times in the unit tests and passed on re-run, so it is a race.
- **Root cause, found with `-race -count=200`** (it reproduced on macOS too, with the same panic and a
  DATA RACE report on `sessionListener.err`):
  - `sessionListener.Close()` closed `done` before the accept loop had recorded its error.
  - `Accept()` could therefore return `(nil, nil)`.
  - `http.Server.Serve` treats that as a connection and starts `conn.serve` with a nil `rwc`.
  - The tests that close a broker (`TestBrokerSourcesAllowlist`, …) hit this.
  - A crashing broker is a denial of service.
- **Fixes:**
  - `Accept` returns `net.ErrClosed` when the error is not yet recorded, and `err` is read and written
    under the mutex.
  - Hardening of the round-3 path:
    - a connection leaves the pending table atomically when its handshake ends;
    - a connection evicted during the handshake is dropped instead of being handed to the server;
    - `LocalAddr` and `RemoteAddr` are captured at handshake time and are never nil.
- **Regression tests:**
  - `TestSessionListenerAcceptAfterClose` (200 close/Accept iterations);
  - `TestBrokerCloseUnderLoad`;
  - `TestBrokerHandshakeEvictionHammer` (valid, silent, half-preamble and abrupt-close clients at once);
  - `TestPreambleConnAddrsNeverNil`;
  - `TestEvictedConnIsNotReleased`.
- **Mutations:**

  | # | Mutation | Result |
  |---|---|---|
  | G1 | `net.ErrClosed` fallback removed | `iteration 0: Accept after Close returned conn=<nil> err=<nil>` |
  | G2 | `RemoteAddr` passes through the underlying conn | `remote address is nil after the handshake` |
  | G3 | `release` always reports "still pending" | `an evicted connection was still released for serving` |
- **Stress runs:**
  - **Linux** (golang:1.27.4 container on the Colima kernel; `ip_local_port_range` 1024–65000 and
    `tcp_tw_reuse=1`, set only in the container's network namespace):
    ```
    go test -race -count=200 ./services/sandbox -run "TestBroker|TestPreambleConn|TestEvictedConn|TestSessionListener"
    ok  github.com/EyalWorkNow/blackbox/services/sandbox  70.500s
    ```
  - **macOS:** about 550 connections per iteration × 200 exhausts the ~16k ephemeral ports under
    TIME_WAIT. Those failures (`can't assign requested address`, 502 `upstream_error`) are
    environmental, so the macOS run is split:
    ```
    go test -race -count=200 … -run 'TestBroker(SessionPreamble|ServeGuards|StalledHandshake|AuthorizerQuery|NilAuthorizer|AuditBounded|SourcesAllowlist)|TestPreambleConn|TestEvictedConn|TestSessionListener'
    ok  github.com/EyalWorkNow/blackbox/services/sandbox  14.027s
    go test -race -count=20 … -run 'TestBrokerHandshakeEvictionHammer|TestBrokerHandshakeFlood|TestBrokerCloseUnderLoad'
    ok  github.com/EyalWorkNow/blackbox/services/sandbox  10.705s
    ```
  - **Windows:** the test binary compiles for `GOOS=windows`. The Windows CI run is in the PR.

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
