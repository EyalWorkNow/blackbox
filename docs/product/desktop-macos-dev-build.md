# BLACKBOX Viewer for macOS — local demo build (unsigned)

What this is: a real macOS application (`BLACKBOX Viewer.app` and a `.dmg`), built with
`apps/desktop/scripts/build-macos-dev.sh` from a release `tauri build` for Apple silicon
(aarch64). It runs without the Tauri development server and talks to the LOCAL demo backend.

What it is not: it is **not signed with an Apple Developer ID and not notarized**. It is
signed *ad hoc* (codesign identity `-`) so that macOS accepts its code signature locally, but
Gatekeeper does not trust it. It is a demo build, not a release (`docs/ops/code-signing.md`).

## Build

```
cd apps/desktop
CARGO_TARGET_DIR=<large disk>/target bash scripts/build-macos-dev.sh <out dir>
```

The script stages the real `bbhelper` sidecar, runs `tauri build --target aarch64-apple-darwin
--bundles app,dmg` with `APPLE_SIGNING_IDENTITY=-`, then checks: `codesign --verify --deep
--strict`, the sidecar is inside the app, `.blackbox` is registered in `Info.plist`
(`CFBundleDocumentTypes`), and reports what Gatekeeper says (expected: rejected). It copies the
`.app`, the `.dmg` and `SHA256SUMS` to the output directory.

## First launch (Gatekeeper)

Because the app is not notarized, double-clicking it the first time shows "cannot be opened
because Apple cannot check it for malicious software" (wording varies by macOS version).

1. Drag `BLACKBOX Viewer.app` from the `.dmg` to `Applications` (or any folder).
2. **Right-click (Control-click) the app → Open → Open.** macOS remembers the choice.
   On macOS 15 and later, if there is no "Open" button: try once, then open
   *System Settings → Privacy & Security*, scroll to the message about BLACKBOX Viewer and click
   *Open Anyway*.
3. Do **not** disable Gatekeeper globally and do not run `xattr -cr` on files you did not
   build yourself. Only do this for a build you produced or received from your own team.

## First-run settings (no hard-coded backend, no secrets)

On first launch the app shows *Set up BLACKBOX*. Enter what the demo stack prints
(`infra/dev/opentdf/.state/env` after `make ent-up`, or the e2e stack's state):

| Field | Demo value (example) |
|---|---|
| Control API | the control service's https origin, e.g. `https://localhost:<control port>` (Data Pool upload/download) |
| Key gateway | `BB_PLATFORM_URL`, e.g. `https://localhost:18100` |
| Sign-in authorization endpoint | `BB_AUTH_ENDPOINT` |
| Sign-in token endpoint | `BB_TOKEN_ENDPOINT` |
| Sign-in client id | the desktop client (`bb-desktop`; `bb-dev-cli` on the demo stack) |
| CA certificate | *Choose CA certificate…* → the stack's `tls/ca.pem`. Accepted only if it is exactly one self-signed CA certificate that macOS does NOT trust (a private deployment CA); bundles and public roots are refused. Its SHA-256 fingerprint is shown — compare it with your administrator |

The app stores these in `~/Library/Application Support/dev.blackbox.viewer/settings.json`
(owner-only permissions). It contains only public configuration: no token, password or key —
plus the SHA-256 of the CA you confirmed. On every start the app checks the CA file again; if it
was replaced or edited, the app opens the settings screen instead of connecting.
*Save and restart* first shows a **native macOS dialog** listing every endpoint (changed ones
as old → new) and the CA's subject and fingerprint; nothing is saved unless you confirm there
(the app's web view cannot draw or click that dialog). Then the app restarts. Changing them later: *Connection settings* on the start
screen. The login session and the device key stay in the macOS Keychain, as before.

## Using it

- **Open a protected file**: double-click a `.blackbox` file in Finder (file association), drag
  it onto the window, or *Open file…*.
- **Upload protected document**: sign in (system browser), pick the organization and the
  document entry you administer, choose a PDF. The PDF is encrypted on this Mac by the helper
  (OpenTDF, tenant/asset/classification attributes) and only the encrypted container is uploaded
  (`POST /v1/assets/{id}/uploads`, then `PUT /v1/uploads/{id}`, DPoP-bound to the device key).
  If the server demands a fresh strong sign-in (step-up), the browser opens again.
- **Open from Data Pool**: lists every organization you belong to with the documents it lets you
  see (members: granted documents; investors/guests: documents shared with them). *Open latest*
  downloads the newest version into memory, checks it against the SHA-256 the server states
  (`X-BB-SHA256`), and opens it like a local file (key release still needs an approved device and
  a grant). *Upload new version…* appears only where you are owner or administrator.
- The helper never follows HTTP redirects (a token or ciphertext is never re-sent elsewhere).

## Limits (honest)

- Unsigned for distribution; Gatekeeper warning on first launch; no automatic updates.
- Apple silicon only (`aarch64`); an Intel build needs `--target x86_64-apple-darwin`.
- The upload/download endpoints are built in a separate workstream (`pool/protected-upload`);
  this build was tested against a mock of their request/response shapes only, not against the
  real control service.
- The macOS Keychain may prompt the first time the (ad-hoc signed) app reads its entries, and
  again after every rebuild (a new ad-hoc signature is a different app to the Keychain).
