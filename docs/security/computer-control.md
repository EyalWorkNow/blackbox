# Computer control: screenshots and GUI input (COMPUTER track)

- Date: 2026-11-29 · Author: Claude (AGENT/SANDBOX research agent) · Review: none yet
- State: **RESEARCHED → DESIGNED**. Nothing in this document was implemented or run. No screenshot or input
  API was called in this track.
- Sources: desk research by a helper agent in this session. It read:
  - developer.apple.com (JSON endpoints) and the macOS 26.4 SDK headers
  - Apple DTS forum answers, labelled DTS
  - learn.microsoft.com
  - flatpak.github.io/xdg-desktop-portal, docs.pipewire.org, libinput.pages.freedesktop.org/libei, xorg.freedesktop.org
  - I rely on its report (MASTER_DIRECTIVE §15). Items it could not confirm are **UNVERIFIED**.
- Related documents:
  - Modes: [agent-isolation.md §5](agent-isolation.md).
  - Approvals: [agent-runtime.md §3](agent-runtime.md).
  - Frame transport: the **E2EE track** (`e2ee-protocol.md`, not yet written). This document only states its requirements.

## 1. Architecture rule

**The agent never holds a screen-capture or input-injection permission.**
- Two Supervisor-launched brokers hold them:
  - The **Screenshot broker** (capture).
  - The **Computer-Control broker** (pointer, keyboard, accessibility tree).
- Each is a separate signed executable with its own OS identity (its own TCC "responsible code" on macOS). It:
  - Shows the OS's own consent UI and indicators.
  - Accepts typed requests from the agent over its broker socket, e.g. `screenshot{display|window, scale}`, `click{x,y}`, `type{text}`, `ax_tree{window}`.
  - Checks each request against policy and the Approval broker.
  - Acts, and logs.
- The agent's sandbox has no display or input socket:
  - No X11 or Wayland socket.
  - No `mach-lookup` to WindowServer.
  - No window station access on Windows.

This keeps Protected-Workspace confinement of the agent intact in Interactive Desktop mode. What the agent can
do on the desktop is exactly what the brokers do for it.

## 2. Per-OS facts

### 2.1 macOS

**Capture:**
- **ScreenCaptureKit** is the supported capture API.
  - `SCStream` is available from macOS 12.3.
  - `SCScreenshotManager.captureImage(contentFilter:configuration:)` is available from 14.0.
  - `CGWindowListCreateImage` is deprecated in 14.0 and obsoleted in 15.0 ("Please use ScreenCaptureKit instead", SDK `CGWindow.h`).
- **Consent:**
  - The **Screen Recording** TCC permission. `CGPreflightScreenCaptureAccess` / `CGRequestScreenCaptureAccess` check and request it.
  - The app needs `NSScreenCaptureUsageDescription`.
  - The app must be restarted after the grant.
- **`SCContentSharingPicker`** (macOS 14+) is an OS-presented picker. The user selects a window, app or display, and the app receives only that filter.
  - DTS calls the permission and the picker "the two documented ways for the person to give consent".
  - UNVERIFIED: that a picker-only flow never triggers the Screen Recording prompt.
- **macOS 15 periodic re-consent.** A recurring alert ("…is requesting to bypass the system private window picker") applies to apps that capture without the picker.
  - It is avoided by using the picker, or by the Apple-granted `com.apple.developer.persistent-content-capture` entitlement, which is "intended for screen sharing products" (VNC-class).
  - The interval is reported as monthly; that is UNVERIFIED as Apple wording.

**Input and UI tree:**
- The **Accessibility** API (`AXUIElement`) needs the process to be a trusted accessibility client (`AXIsProcessTrustedWithOptions`; the prompt is asynchronous).
- `CGEventPost` and event taps are gated by "event synthesizing" and "event listening" checks (`CGPreflightPostEventAccess`, `CGPreflightListenEventAccess`).
  - Mapping these to the Accessibility and Input Monitoring panes is UNVERIFIED.

**App Sandbox:**
- DTS: a sandboxed app *can* use Input Monitoring (event taps).
- It *cannot* use Accessibility without temporary-exception entitlements.
- `CGEventPost` from a sandboxed app is UNVERIFIED.
- **So the Computer-Control broker cannot be App-Sandboxed.** It is a Developer-ID-signed, hardened-runtime helper with a minimal attack surface.

**Secure Input:**
- When `EnableSecureEventInput` is on (password fields enable it automatically), keystrokes go only to the focused app and are not echoed to event monitors.
- `IsSecureEventInputEnabled()` tells the broker a password field is focused.
- **Policy:** while Secure Input is on, the broker refuses `type` requests and blurs or blocks capture. Typing a secret is a Secrets-broker action with its own approval, never free text from the agent.

**TCC attribution:** a CLI run from Terminal is attributed to Terminal. That is why the brokers are separate signed apps launched by the Supervisor: grants are scoped to *our* broker, not to "Terminal" (which every agent run from it would inherit).

### 2.2 Windows

**Windows Graphics Capture (WGC):**
- `GraphicsCapturePicker` is the system picker. The system draws a yellow border around the captured item.
- `IGraphicsCaptureItemInterop::CreateForWindow` / `CreateForMonitor` capture programmatically (1903+).
- `GraphicsCaptureAccess.RequestAccessAsync(Borderless | Programmatic)` is a user-consent request (20348+).
- `IsBorderRequired = false` is honoured only if borderless access was granted, and is ignored if another app requires the border.
- Packaged-app capabilities: `graphicsCapture`, `graphicsCaptureProgrammatic`, `graphicsCaptureWithoutBorder`.
- UNVERIFIED: whether an AppContainer app may capture other apps' windows with `graphicsCaptureProgrammatic` + consent.
- **Policy:** the border always stays on. We never request `Borderless`.

**DXGI Desktop Duplication:**
- No consent prompt, no border.
- Only LOCAL_SYSTEM can access the secure desktop.
- Default limit of 4 duplicating processes per session.
- **We do not use it**, because it gives the user no indicator.

**Secure desktop:**
- UAC prompts run on the secure desktop: "only Windows processes can access" it. Neither the agent nor our broker can see or click UAC.
- **This is correct, and we keep it.** Elevation is never automatable by the agent.
- Ctrl+Alt+Del not being capturable is UNVERIFIED but follows from the same mechanism.

**UIPI, UI Automation and SendInput:**
- `SendInput` "is subject to UIPI": input reaches only processes at equal or lower integrity, and failure is **silent**.
- Without UIAccess, UI Automation cannot touch elevated UI.
- UIAccess needs Authenticode signing, installation in Program Files and `uiAccess="true"`. It is meant for assistive technology.
- **Policy:**
  - The broker runs at medium IL **without UIAccess**, so it cannot drive admin windows.
  - It verifies each action's effect by re-capture, because UIPI failures are silent.
  - `inputInjectionBrokered` input only reaches the same AppContainer, so it is useless for desktop control.

**`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`:**
- Our own Supervisor or approval windows can opt out of captures.
- Microsoft says it is **not a security feature**. We use it to keep approval prompts out of the agent's screenshots: hygiene, not a boundary. The desktop workstream treats it the same way (C-desktop §2, VIEW-04).

### 2.3 Linux

**Wayland:**
- The compositor is the display server, so clients do not receive other clients' pixels or input.
- The explicit primary-source security statement is UNVERIFIED. The model is implied by the existence of the portals.
- Capture and injection go through **xdg-desktop-portal**:
  - `org.freedesktop.portal.ScreenCast` v6:
    - `SelectSources` for monitor, window or virtual sources.
    - `cursor_mode`.
    - `persist_mode` 0/1/2 with **single-use** `restore_token`s, invalidated on revocation.
  - `Start` normally shows a dialog.
  - `OpenPipeWireRemote` returns a restricted PipeWire fd where "only the screen cast stream nodes will be available". The client never gets the PipeWire socket.
  - `org.freedesktop.portal.RemoteDesktop` v2: keyboard, pointer and touch devices.
    - `ConnectToEIS` returns a **libei** fd. After that, input must go exclusively via EIS.
    - Emulated input is distinguishable, so the compositor can apply policy.
  - `org.freedesktop.portal.Screenshot` v3 for single shots.
- **Coverage:**
  - The KDE backend implements ScreenCast, Screenshot, RemoteDesktop, InputCapture and Clipboard.
  - xdg-desktop-portal-wlr implements **no RemoteDesktop**.
  - GNOME RemoteDesktop/EIS support is UNVERIFIED in this pass.
- **Policy:** the broker is the portal client. It holds the PipeWire fd and the EIS fd, keeps no restore token by default (`persist_mode=0`), and re-asks per session.

**X11 — no isolation:**
- Any client can `GetImage` the root window.
- XTEST synthesises input, and `XTestGrabControl` makes a client "impervious to server grabs".
- RECORD captures "all events, including input device events that go to no clients", across all clients, unaffected by grabs.
- Only the opt-in SECURITY extension's "untrusted" clients are restricted.
- **Consequences:**
  - Any process with the X11 socket (`/tmp/.X11-unix`, `DISPLAY`, `~/.Xauthority`) can screenshot, keylog and inject.
  - Protected Workspace never binds the X11 socket or the abstract `@/tmp/.X11-unix/X0`. The network namespace covers the abstract socket, and Landlock ABI 6 scoping covers it otherwise.
  - Interactive Desktop on X11 is only offered as Unrestricted, with an explicit warning.
- Flatpak's `--socket=x11` has the same problem (inference). Prefer `--socket=wayland`.

## 3. What a sandboxed process can do, per OS (summary)

| | macOS (Seatbelt / VM agent) | Windows (AppContainer / separate user) | Linux (bwrap) |
|---|---|---|---|
| Capture the screen itself | No: no WindowServer `mach-lookup`, no TCC grant | AppContainer: only with WGC capability + consent (UNVERIFIED for other windows); separate user on another desktop: no | No display socket bound: no |
| Inject input | No | UIPI + separate desktop: no | No |
| Via broker | Yes, per request, with OS indicator | Yes, with yellow border | Yes, via portal dialog |
| Elevation / secure prompts | Not reachable (and Secure Input respected) | Secure desktop not reachable | Polkit agent not reachable (no D-Bus) |

## 4. Broker policy (design)

- **Mode gate.** The Screenshot and Computer-Control brokers refuse all requests unless the session is in
  Interactive Desktop and the user has accepted that mode on their trusted device (signed approval,
  agent-runtime.md §3).
- **Scope:**
  - Default scope is **one window or app picked by the user in the OS picker** (macOS `SCContentSharingPicker`, Windows `GraphicsCapturePicker`, portal `SelectSources`).
  - Whole-display capture is a separate approval.
  - The broker crops and filters to that scope before anything leaves it.
- **Redaction before transport:**
  - The broker excludes our own windows (macOS picker exclusion by bundle ID; `WDA_EXCLUDEFROMCAPTURE` on Windows).
  - It blocks frames while Secure Input or a password field is focused.
  - Optional OCR-based masking of secret-like strings. That is best effort and never a guarantee.
- **Input actions:**
  - Rate-limited.
  - Each carries the screenshot hash it was computed against. The broker re-captures and refuses if the target region changed (TOCTOU between "agent saw" and "broker clicks").
  - Typing into fields whose AX role is secure text is refused.
  - Some targets need a fresh, action-bound approval: Terminal and other shells, System Settings / Control Panel, browsers on payment and sign-in pages (via the URL from the AX tree), package installers, our own Supervisor UI.
  - Our own Supervisor UI is **never** controllable by the agent. That rule is enforced by the broker, not by asking the model.
- **Indicators.** OS indicators stay on: macOS capture indicator, Windows yellow border, portal dialogs. We never request borderless capture or persistent-capture entitlements for agent use.
- **Audit.** Every frame request and every input action is logged: agent, session, scope, a hash of the frame (not the frame), the action, its approval id and its result.

## 5. Frame transport (requirements handed to the E2EE track)

- Frames, AX trees and clipboard contents are **content**. They are end-to-end encrypted from the desktop broker to the user's paired mobile device and **never** decryptable by the relay or control plane (directive §4, §5).
- Per-purpose keys: screenshot frames must not share keys with terminal output or approvals.
- Size and rate limits per session, and back-pressure. A frame flood must not starve the approval channel: approvals get their own channel or priority.
- The local agent→broker path is a Unix socket or named pipe inside the machine, covered by OS access control, not by E2EE.
  - Frames sent to the **model provider**, because the agent needs to see the screen, leave our E2EE boundary by design. The UI must say so per session (directive §5, last paragraph).
- Not designed here: the protocol, key schedule and pairing. Those belong to the E2EE track.

## 6. Open questions
1. Does a picker-only ScreenCaptureKit flow avoid Screen Recording TCC entirely on macOS 15/26? Needs a test on a Mac with a signed helper.
2. Can an AppContainer'd capture helper use WGC on other apps' windows with `graphicsCaptureProgrammatic`? Needs Windows hardware.
3. GNOME RemoteDesktop/libei status and policy on current GNOME. Interactive Desktop on wlroots compositors lacks RemoteDesktop entirely.
4. Product decision: is whole-display capture ever allowed, or only picked windows?
