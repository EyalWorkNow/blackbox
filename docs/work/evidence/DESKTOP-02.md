# DESKTOP-02 evidence — file association and path handling

- Date: 2026-11-29 · Author: Claude (workstream C agent) · Review: none yet
- State: path handling **LOCALLY_TESTED + Windows CI**; association **present in the generated, unsigned installer sources only** (never installed on a real machine). Signed installer: **not done** (SUPPLY-02, cost/credential decision).
- Acceptance: *malformed path and file association tests pass.*

## Association
`tauri.conf.json` `bundle.fileAssociations` → `.blackbox`, role Viewer. The Windows CI job builds NSIS + MSI and checks the generated sources (run 46286356071):
```
WiX: src-tauri/target/release/wix/x64/main.wxs
119:                    <Extension Id="blackbox" Advertise="yes">
NSIS: src-tauri/target/release/nsis/x64/installer.nsi
691:!insertmacro APP_ASSOCIATE "blackbox" "BLACKBOX protected file" ... "$\"$INSTDIR\${MAINBINARYNAME}.exe$\" $\"%1$\""
```
The shell passes the file as `"%1"` in argv; `path::file_args` takes at most one non-flag argument. Not tested: installing the MSI/NSIS and double-clicking on a real desktop (OPEN-004), uninstall cleanup, per-machine vs per-user registration.

## Path validation (`src-tauri/src/path.rs`)
Refused before any filesystem access, each with a unit test:

| Input class | Example | Result |
|---|---|---|
| empty / NUL / > 4096 bytes (bytes, not chars) | `"/x/a\0.blackbox"` | `Empty` / `NulByte` / `TooLong` |
| traversal: any `..` component, even in absolute paths | `C:\Users\..\..\Windows\x.blackbox`, `../file.blackbox` | `Traversal` |
| UNC / WebDAV / `//` | `\\server\share\x.blackbox`, `\\host@SSL\DavWWWRoot\x.blackbox` | `UncPath` (avoids NTLM leak to attacker hosts; product decision whether to allow shares later) |
| Win32 device / verbatim namespaces | `\\.\PhysicalDrive0`, `\\?\GLOBALROOT\…`, `//./pipe/x`, `\\?\UNC\…` | `DeviceNamespace` |
| DOS device names in any component, incl. `COM¹`, `CONIN$`, trailing space | `NUL.blackbox`, `AUX .blackbox`, `C:\x\NUL\y.blackbox` | `ReservedName` |
| NTFS alternate data streams (Windows) | `C:\x\a.blackbox:secret` | `AlternateDataStream` |
| relative, drive-relative, root-relative (Windows) | `C:x.blackbox`, `\x\a.blackbox` | `NotAbsolute` |
| wrong extension, trailing dot/space | `a.blackbox.exe`, `a.blackbox.` | `WrongExtension` |
| non-UTF-8 (Unix bytes `\xff\xfe`) / unpaired UTF-16 surrogate (Windows) | — | `NotUtf8` |
| symlink to a non-container; directory; missing; > 512 MiB | — | `WrongExtension` / `NotAFile` / `NotFound` / `TooLarge` |
| canonical path resolving to `\\?\UNC\…` (mapped drive, junction) | — | `UncPath` |

Paths with spaces, quotes, `&`, `;`, `$(x)`, `%PATH%`, Hebrew and Latin-1 reach the helper intact (`denied_open::path_with_spaces_and_unicode_reaches_helper_intact`); the helper is spawned without a shell.

## Concurrent opens (`state.rs`)
Generation counter: a slower earlier open never replaces a newer one; ≤4 opens in flight; a new open drops the previous plaintext; one-shot, token-bound hand-out to the WebView. Unit-tested.

## Commands and results
`cargo test --locked` (macOS: lib 33 passed; Windows CI: lib 35 passed — the Windows-only ADS, surrogate and drive-form tests run there).

## Residual
Signed installer; real-desktop association test; single-instance behaviour (a second double-click starts a second process, each with its own session).
