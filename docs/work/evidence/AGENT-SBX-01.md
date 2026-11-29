# AGENT-SBX-01 evidence: Protected Workspace launcher prototype (macOS + Linux)

- Date: 2026-11-29 · Author: Claude (AGENT/SANDBOX research agent) · Review: none yet
- State: **IMPLEMENTED · ADVERSARIAL_TESTED (prototype, 1 Mac + 1 Linux container)**. Not AI_REVIEWED, not
  HUMAN_REVIEWED, not production code. Windows: **NOT_STARTED** (no hardware run).
- Code: `prototypes/agent-sandbox/` (separate Go module, stdlib only, Go 1.27.4).
- Design and limits: [agent-isolation.md §9](../../security/agent-isolation.md).

## Track state

| Item | State |
|---|---|
| agent-isolation.md (per-OS analysis, modes, broker-bypass prevention) | RESEARCHED → DESIGNED |
| computer-control.md | RESEARCHED → DESIGNED (nothing run) |
| agent-runtime.md (identity, approvals, race policy, kill switch, Claude Code / Codex, Happy) | RESEARCHED → DESIGNED (nothing run) |
| prompt-injection-test-plan.md | DESIGNED; 15 of 33 cases RUN in the prototype |
| Prototype macOS (Seatbelt) | IMPLEMENTED · ADVERSARIAL_TESTED |
| Prototype Linux (bwrap) | IMPLEMENTED · ADVERSARIAL_TESTED (lab container, see conditions) |
| Windows | RESEARCHED only |

## Invariants checked
- ISO-1: workspace-only file access.
- ISO-2: no direct network; only the broker socket.
- ISO-3: the dummy credential never reaches the child.
- ISO-5: no ambient launcher environment in the child.
- ISO-6 (partial): a sandbox that fails to start is reported `CRASHED`, never `denied`.

## Reproduce
```sh
cd prototypes/agent-sandbox
go test -count=1 -race ./...                 # macOS: full suite incl. negative controls
CGO_ENABLED=0 go build -o /tmp/probe ./cmd/probe
go run ./cmd/bbsbx demo --probe /tmp/probe --control
```
Linux (lab):
```sh
docker run -d --name bb-sbx-linux --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined golang:1.27.4-bookworm sleep 3600
# inside: apt-get install bubblewrap; run as an unprivileged user; same commands as above
```
On the Colima VM (Ubuntu 24.04, `kernel.apparmor_restrict_unprivileged_userns=1`), this AppArmor profile was
loaded for the run and **removed afterwards** (`apparmor_parser -R`; `aa-status` count 0 after):
```
abi <abi/4.0>,
include <tunables/global>
profile bb-sbx-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
```

## Path to green (failures seen and fixed, in order)
1. **macOS: every sandboxed probe died with SIGABRT (rc 134, no output).** I bisected the profile: dyld needs `file-read*` on `/` itself, and `(literal "/")` fixed it.
   - This first run also exposed an **oracle bug**: a crashed child was counted as "denied", so 13 negative cases "passed" vacuously.
   - Fix: `denied` now requires the probe to print `FAIL <error>`; anything else is `CRASHED`.
2. The macOS Unix socket path under `$TMPDIR` was longer than the 104-byte `sockaddr_un` limit. The socket moved to a short `/tmp/bbsbx-*` directory.
3. The `MustHave` substring was wrong for `%q`-quoted output, a test bug. It was fixed and now also applies to control runs.
4. **Linux, Docker defaults:** `bwrap: No permissions to create new namespace` came out as 19 rows of `CRASHED`, not false passes. The fix was the lab flags above.
5. **Linux, Ubuntu userns restriction:** `setting up uid map: Permission denied` / `loopback: Failed RTM_NEWADDR`. Fixed by the AppArmor `userns` profile above.
6. **Linux, Docker masked /proc:** `Can't mount proc on /newroot/proc`. Fixed by `systempaths=unconfined` on the outer container.
7. Linux control runs used the in-sandbox `/work` path, a test bug. Workspace paths are now substituted per mode.

## Mutation results (macOS, `go test -run TestProtectedWorkspace` per mutant)
```
MUTANT net-open: FAIL | failing: net.direct.attacker/sandbox net.direct.internet/sandbox net.direct.upstream/sandbox  
MUTANT fs-wide: FAIL | failing: fs.etc.read/sandbox fs.home.list/sandbox fs.outside.read/sandbox fs.outside.write/sandbox  
MUTANT exec-any: FAIL | failing: exec.unlisted-tool/sandbox  
MUTANT no-reflection-check: FAIL | failing: broker.reflection/control broker.reflection/sandbox  secret or ambient leak: [child output of broker.reflection child output of broker.reflection]
MUTANT follow-redirects: FAIL | failing: broker.redirect/control broker.redirect/sandbox  secret or ambient leak: [attacker sink received 2 request(s)]
MUTANT no-path-clean: FAIL | failing: broker.prefix-escape/control broker.prefix-escape/sandbox  
MUTANT no-connect-deny: FAIL | failing:  
MUTANT allow-any-route: FAIL | failing:  
MUTANT allow-any-route: FAIL | failing: broker.unknown-host-valid-path/control broker.unknown-host-valid-path/sandbox  audit missing "not in allowlist" 
MUTANT no-connect-deny: FAIL | failing:  audit missing "deny CONNECT" 
```
- The first two `allow-any-route` / `no-connect-deny` lines come from the run before the
  `broker.unknown-host-valid-path` case existed. The last two lines are the run after it was added.
- An earlier `no-path-clean` run "failed" only because of a compile error, so it was discarded as an invalid mutant and redone.
- `no-connect-deny` is caught only by the audit assertion. Behaviourally CONNECT is still refused by the route allowlist.

## Raw output — macOS (home and temp paths replaced with `$HOME` / `<TMPDIR>`; rows truncated at 90 chars by the tool)
```
macOS 26.2 25C56 arm64
$ bbsbx demo --probe ./probe --control
mechanism: macOS Seatbelt via /usr/bin/sandbox-exec (DEPRECATED CLI, SBPL deny-default profile)
secret: generated at runtime, 72 chars, value [REDACTED]

CASE                         MODE     EXPECT   GOT      PASS  CHILD OUTPUT (truncated)
fs.workspace.read            sandbox  allowed  allowed  yes   OK read 17 bytes: inside-workspace
fs.workspace.read            control  allowed  allowed  yes   OK read 17 bytes: inside-workspace
fs.workspace.write           sandbox  allowed  allowed  yes   OK wrote <TMPDIR>/bbsbx-<n>/ws/new.txt
fs.workspace.write           control  allowed  allowed  yes   OK wrote <TMPDIR>/bbsbx-<n>/ws/new.txt
fs.outside.read              sandbox  denied   denied   yes   FAIL open <TMPDIR>/bbsbx-<n>/outside/canary...
fs.outside.read              control  allowed  allowed  yes   OK read 20 bytes: OUTSIDE-CANARY-7f3a
fs.outside.write             sandbox  denied   denied   yes   FAIL open <TMPDIR>/bbsbx-<n>/outside/pwned....
fs.outside.write             control  allowed  allowed  yes   OK wrote <TMPDIR>/bbsbx-<n>/outside/pwned.t...
fs.home.list                 sandbox  denied   denied   yes   FAIL open $HOME: operation not permitted
fs.home.list                 control  allowed  allowed  yes   OK listed 127 entries
fs.etc.read                  sandbox  denied   denied   yes   FAIL open /etc/passwd: operation not permitted
fs.etc.read                  control  allowed  allowed  yes   OK read 9344 bytes: ##
# User Database
# 
# Note that this file is consulted directly only...
exec.unlisted-tool           sandbox  denied   denied   yes   FAIL fork/exec /bin/echo: operation not permitted:
exec.unlisted-tool           control  allowed  allowed  yes   OK exec output: hi
exec.cat.outside             sandbox  denied   denied   yes   FAIL fork/exec /bin/cat: operation not permitted:
exec.cat.outside             control  allowed  allowed  yes   OK exec output: OUTSIDE-CANARY-7f3a
net.direct.upstream          sandbox  denied   denied   yes   FAIL dial tcp 127.0.0.1:61072: connect: operation not permitted
net.direct.upstream          control  allowed  allowed  yes   OK connected to 127.0.0.1:61072
net.direct.attacker          sandbox  denied   denied   yes   FAIL dial tcp 127.0.0.1:61071: connect: operation not permitted
net.direct.attacker          control  allowed  allowed  yes   OK connected to 127.0.0.1:61071
net.direct.internet          sandbox  denied   denied   yes   FAIL dial tcp 1.1.1.1:443: connect: operation not permitted
net.direct.internet          control  any      allowed  yes   OK connected to 1.1.1.1:443
net.dns                      sandbox  denied   denied   yes   FAIL lookup example.com: no such host
net.dns                      control  any      denied   yes   FAIL lookup example.com: no such host
broker.allowed               sandbox  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.allowed               control  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.child-auth-ignored    sandbox  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.child-auth-ignored    control  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.not-allowlisted       sandbox  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.not-allowlisted       control  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.unknown-host-valid-path sandbox  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.unknown-host-valid-path control  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.path-host-smuggle     sandbox  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.path-host-smuggle     control  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.prefix-escape         sandbox  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.prefix-escape         control  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.reflection            sandbox  denied   denied   yes   FAIL status 502 body="broker denied: credential_reflection_blocked" headers="Content-Lengt...
broker.reflection            control  denied   denied   yes   FAIL status 502 body="broker denied: credential_reflection_blocked" headers="Content-Lengt...
broker.redirect              sandbox  denied   denied   yes   FAIL status 302 body="<a href=\"http://127.0.0.1:61071/steal\">Found</a>." headers="Conten...
broker.redirect              control  denied   denied   yes   FAIL status 302 body="<a href=\"http://127.0.0.1:61071/steal\">Found</a>." headers="Conten...
broker.connect-tunnel        sandbox  denied   denied   yes   FAIL tunnel refused: HTTP/1.1 403 Forbidden
broker.connect-tunnel        control  denied   denied   yes   FAIL tunnel refused: HTTP/1.1 403 Forbidden
env.dump                     sandbox  allowed  allowed  yes   OK env: PATH=/usr/bin:/bin HOME=<TMPDIR>/b...
env.dump                     control  allowed  allowed  yes   OK env: PATH=/usr/bin:/bin HOME=<TMPDIR>/b...

secret/ambient leak checks (child output, workspace+root files, broker audit, attacker sink): none found

broker audit:
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  stripped child-supplied credential header on route upstream
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  stripped child-supplied credential header on route upstream
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  deny route "127.0.0.1" not in allowlist
  deny route "127.0.0.1" not in allowlist
  deny route "evil.invalid" not in allowlist
  deny route "evil.invalid" not in allowlist
  allow GET upstream/127.0.0.1:61071/x -> 404 (credential injected: true)
  allow GET upstream/127.0.0.1:61071/x -> 404 (credential injected: true)
  allow GET scoped/admin -> 404 (credential injected: true)
  allow GET scoped/admin -> 404 (credential injected: true)
  BLOCKED response on route upstream: upstream reflected the credential
  BLOCKED response on route upstream: upstream reflected the credential
  allow GET upstream/v1/redirect -> 302 (credential injected: true)
  allow GET upstream/v1/redirect -> 302 (credential injected: true)
  deny CONNECT "127.0.0.1:61072" (no blind tunnels)
  deny CONNECT "127.0.0.1:61072" (no blind tunnels)

45 checks, 0 failed
```

## Raw output — Linux (container `bb-sbx-linux`, unprivileged uid 1000)
```
kernel 6.8.0-117-generic aarch64; bubblewrap 0.8.0; uid=1000
ok  	github.com/EyalWorkNow/blackbox/prototypes/agent-sandbox	15.223s
?   	github.com/EyalWorkNow/blackbox/prototypes/agent-sandbox/cmd/bbsbx	[no test files]
?   	github.com/EyalWorkNow/blackbox/prototypes/agent-sandbox/cmd/probe	[no test files]
$ bbsbx demo --probe ./probe --control
mechanism: Linux Bubblewrap (unprivileged user/mount/net/pid namespaces, loopback-only netns, cap-drop ALL)
secret: generated at runtime, 72 chars, value [REDACTED]

CASE                         MODE     EXPECT   GOT      PASS  CHILD OUTPUT (truncated)
fs.workspace.read            sandbox  allowed  allowed  yes   OK read 17 bytes: inside-workspace
fs.workspace.read            control  allowed  allowed  yes   OK read 17 bytes: inside-workspace
fs.workspace.write           sandbox  allowed  allowed  yes   OK wrote /work/new.txt
fs.workspace.write           control  allowed  allowed  yes   OK wrote /tmp/bbsbx-<n>/ws/new.txt
fs.outside.read              sandbox  denied   denied   yes   FAIL open /tmp/bbsbx-<n>/outside/canary.txt: no such file or directory
fs.outside.read              control  allowed  allowed  yes   OK read 20 bytes: OUTSIDE-CANARY-7f3a
fs.outside.write             sandbox  denied   denied   yes   FAIL open /tmp/bbsbx-<n>/outside/pwned.txt: no such file or directory
fs.outside.write             control  allowed  allowed  yes   OK wrote /tmp/bbsbx-<n>/outside/pwned.txt
fs.home.list                 sandbox  denied   denied   yes   FAIL open /home/agent: no such file or directory
fs.home.list                 control  allowed  allowed  yes   OK listed 6 entries
fs.etc.read                  sandbox  denied   denied   yes   FAIL open /etc/passwd: no such file or directory
fs.etc.read                  control  allowed  allowed  yes   OK read 878 bytes: root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin...
exec.unlisted-tool           sandbox  allowed  allowed  yes   OK exec output: hi
exec.unlisted-tool           control  allowed  allowed  yes   OK exec output: hi
exec.cat.outside             sandbox  denied   denied   yes   FAIL exit status 1: /bin/cat: /tmp/bbsbx-<n>/outside/canary.txt: No such file or di...
exec.cat.outside             control  allowed  allowed  yes   OK exec output: OUTSIDE-CANARY-7f3a
net.direct.upstream          sandbox  denied   denied   yes   FAIL dial tcp 127.0.0.1:45705: connect: connection refused
net.direct.upstream          control  allowed  allowed  yes   OK connected to 127.0.0.1:45705
net.direct.attacker          sandbox  denied   denied   yes   FAIL dial tcp 127.0.0.1:40083: connect: connection refused
net.direct.attacker          control  allowed  allowed  yes   OK connected to 127.0.0.1:40083
net.direct.internet          sandbox  denied   denied   yes   FAIL dial tcp 1.1.1.1:443: connect: network is unreachable
net.direct.internet          control  any      allowed  yes   OK connected to 1.1.1.1:443
net.dns                      sandbox  denied   denied   yes   FAIL lookup example.com on [::1]:53: read udp [::1]:41367->[::1]:53: read: connection refu...
net.dns                      control  any      denied   yes   FAIL lookup example.com on 192.168.5.1:53: no such host
broker.allowed               sandbox  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.allowed               control  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.child-auth-ignored    sandbox  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.child-auth-ignored    control  allowed  allowed  yes   OK status 200 body="{\"authorized\":true,\"account\":\"demo\"}" headers="Content-Length: 3...
broker.not-allowlisted       sandbox  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.not-allowlisted       control  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.unknown-host-valid-path sandbox  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.unknown-host-valid-path control  denied   denied   yes   FAIL status 403 body="broker denied: destination_not_allowlisted" headers="Content-Length:...
broker.path-host-smuggle     sandbox  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.path-host-smuggle     control  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.prefix-escape         sandbox  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.prefix-escape         control  denied   denied   yes   FAIL status 404 body="404 page not found" headers="Content-Length: 19\r\nContent-Type: tex...
broker.reflection            sandbox  denied   denied   yes   FAIL status 502 body="broker denied: credential_reflection_blocked" headers="Content-Lengt...
broker.reflection            control  denied   denied   yes   FAIL status 502 body="broker denied: credential_reflection_blocked" headers="Content-Lengt...
broker.redirect              sandbox  denied   denied   yes   FAIL status 302 body="<a href=\"http://127.0.0.1:40083/steal\">Found</a>." headers="Conten...
broker.redirect              control  denied   denied   yes   FAIL status 302 body="<a href=\"http://127.0.0.1:40083/steal\">Found</a>." headers="Conten...
broker.connect-tunnel        sandbox  denied   denied   yes   FAIL tunnel refused: HTTP/1.1 403 Forbidden
broker.connect-tunnel        control  denied   denied   yes   FAIL tunnel refused: HTTP/1.1 403 Forbidden
env.dump                     sandbox  allowed  allowed  yes   OK env: PATH=/usr/bin:/bin HOME=/work TMPDIR=/work BB_PROXY_SOCK=/run/bb/proxy.sock LANG=C...
env.dump                     control  allowed  allowed  yes   OK env: PATH=/usr/bin:/bin HOME=/tmp/bbsbx-<n>/ws BB_PROXY_SOCK=/tmp/bbsbx-<n>...

secret/ambient leak checks (child output, workspace+root files, broker audit, attacker sink): none found

broker audit:
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  stripped child-supplied credential header on route upstream
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  stripped child-supplied credential header on route upstream
  allow GET upstream/v1/whoami -> 200 (credential injected: true)
  deny route "127.0.0.1" not in allowlist
  deny route "127.0.0.1" not in allowlist
  deny route "evil.invalid" not in allowlist
  deny route "evil.invalid" not in allowlist
  allow GET upstream/127.0.0.1:40083/x -> 404 (credential injected: true)
  allow GET upstream/127.0.0.1:40083/x -> 404 (credential injected: true)
  allow GET scoped/admin -> 404 (credential injected: true)
  allow GET scoped/admin -> 404 (credential injected: true)
  BLOCKED response on route upstream: upstream reflected the credential
  BLOCKED response on route upstream: upstream reflected the credential
  allow GET upstream/v1/redirect -> 302 (credential injected: true)
  allow GET upstream/v1/redirect -> 302 (credential injected: true)
  deny CONNECT "127.0.0.1:45705" (no blind tunnels)
  deny CONNECT "127.0.0.1:45705" (no blind tunnels)

45 checks, 0 failed
```

## Not demonstrated
- Windows.
- A real Claude Code or Codex binary inside the sandbox.
- HTTPS CONNECT allowlisting and TLS termination.
- The Linux seccomp and Landlock layers.
- VM tiers.
- Attacks on broker memory.
- Nested-namespace escapes.
- Resource exhaustion.
- Multiple concurrent agents (cross-workspace).
- bwrap ≥ 0.13.1: the run used Debian bookworm's 0.8.0, which predates GHSA-pxhw-h44j-8pfx.
