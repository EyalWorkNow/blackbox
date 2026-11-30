# Apple Network Extension / System Extension — requirements and plan (NOT activated)

Status: **RESEARCHED**. Nothing here is requested, provisioned or enabled. No Apple Developer account exists.

## Why it might be needed

The current desktop viewer does not need any network filtering: it talks to the BLACKBOX gateway/IdP over
TLS from the `bbhelper` sidecar and opens the system browser for login. A Network Extension becomes relevant
only for later workstreams (Desktop Security Supervisor / Protected Workspace in the master directive §7):
per-app egress control for agent sessions, DNS policy, or a device tunnel to the tenant gateway.

## Entitlements involved

| Capability | Entitlement (value) | Notes |
|---|---|---|
| Packet tunnel (device VPN) | `com.apple.developer.networking.networkextension` = `packet-tunnel-provider` (`-systemextension` for Developer ID) | NEPacketTunnelProvider |
| Per-app / transparent proxy | same key, `app-proxy-provider` / `transparent-proxy-provider` (`-systemextension`) | egress control per process |
| Content filter | same key, `content-filter-provider` (`-systemextension`) | NEFilterDataProvider; inspects flows |
| DNS proxy / settings | same key, `dns-proxy` / `dns-settings` | DNS policy |
| Installing a system extension | `com.apple.developer.system-extension.install` (host app) | macOS 10.15+; NE outside the App Store must be a *system* extension |
| App groups | `com.apple.security.application-groups` | host app ↔ extension IPC |
| Keychain sharing (if needed) | `keychain-access-groups` | shared tokens between app and extension |

## What requires a paid account

- **All of the above.** Network Extension and System Extension entitlements are restricted: they need an
  Apple Developer Program membership, an App ID with the capability enabled, and a **provisioning profile**
  embedded in both the host app and the extension. Ad-hoc / unsigned builds cannot load them (with SIP on).
- Developer ID distribution (outside the App Store) additionally needs the Developer ID certificate and
  notarization (see `code-signing.md`).
- Content-filter and transparent-proxy on managed fleets: silent approval needs MDM profiles
  (`com.apple.system-extension-policy`, `com.apple.webcontent-filter`); otherwise the user approves in System
  Settings → Privacy & Security → Login Items & Extensions.

## Local development without a paid account

Possible only with SIP partially disabled (`systemextensionsctl developer on`), on a dedicated test Mac,
never on a user machine. Not done here.

## Plan (each step needs a human decision first)

1. Decide whether any planned feature truly needs NE (vs. a userspace proxy or OS firewall APIs).
2. Enrol the organisation in the Apple Developer Program; request NE capability on a dedicated App ID.
3. Add a separate Xcode/Swift extension target (Tauri cannot build it); embed under
   `Contents/Library/SystemExtensions/`; activate with `OSSystemExtensionRequest` from the host app.
4. IPC host↔extension through an app group + XPC with code-signing-requirement checks on both ends.
5. Threat model update: the extension sees all matching traffic; it must not log payloads; updates must be
   signed and notarized (a malicious update is critical per master directive §12).
