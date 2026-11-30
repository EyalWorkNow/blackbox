# Desktop dependency advisories — accepted, tracked risks

## DA-1: `glib` 0.18.5 — GHSA-wrw7-89jp-8q8g / RUSTSEC-2024-0429 (unsound `VariantStrIter`)

- **Alert:** Dependabot alert #1 on `main` (moderate), `apps/desktop/src-tauri/Cargo.lock`.
  Advisory: https://github.com/advisories/GHSA-wrw7-89jp-8q8g ·
  https://rustsec.org/advisories/RUSTSEC-2024-0429.html · upstream fix
  https://github.com/gtk-rs/gtk-rs-core/pull/1343 (fixed in `glib` 0.20.0).
- **Issue:** the `Iterator`/`DoubleEndedIterator` impls of `glib::VariantStrIter` can produce a
  NULL-pointer dereference (unsound safe API). Only code that iterates a GVariant string array through
  that type is affected.
- **Where it comes from:** Linux only (gtk-rs 0.18 stack). `cargo tree -i glib@0.18.5 --target
  x86_64-unknown-linux-gnu`: atk, cairo-rs, gdk, gdk-pixbuf, gdkx11, gio, gtk 0.18.2, javascriptcore-rs
  1.1.2, muda 0.20.0, pango, soup3 0.5.0, tao 0.37.3, tauri 2.12.5, tauri-runtime(-wry), webkit2gtk
  2.0.2, wry 0.57.4. Not linked on macOS or Windows builds.
- **Exposure check (2026-11-30):** `grep -rn "VariantStrIter|str_array_iter|array_iter_str"` over
  `apps/desktop/src-tauri/{src,tests,examples}` → no references; the same grep over the unpacked sources
  of **every** package in `cargo metadata` (Linux-only crates included), excluding `glib` itself → no
  references. No code in the dependency graph calls the unsound API. This is a source-level check of the
  pinned versions; it must be repeated whenever the lockfile changes.
- **Fix available but not adopted yet:** `tauri` 2.13.0 / `tauri-build` 2.8.0 / `wry` 0.58 move to
  `gtk` 0.19 / `glib` 0.22.11; together with `rfd` 0.18.0 (rfd 0.16 links gtk-sys 0.18 and conflicts
  with gtk 0.19) and `@tauri-apps/{cli,api}` 2.13.0 this resolves and **all 58 Rust tests and 23 frontend
  tests pass on macOS** (local trial, not committed). It is not committed because
  `docs/oss/desktop-shell-qualification.md` §1 requires a Tauri pin ≥14 days old; 2.13.0 was released
  2026-11-28 → eligible **2026-12-12**. Linux/Windows build of the upgrade was not run.
- **Decision:** accepted, tracked risk until the upgrade is eligible. Owner: desktop workstream.
  Re-check: on 2026-12-12 upgrade to tauri ≥2.13.x + rfd 0.18 and close the alert by the lockfile change
  (the alert is not dismissed manually). A human may instead waive the 14-day rule now.

## DA-2: `zvariant`, `zvariant_derive`, `zbus_names` — RUSTSEC-2026-0370/0372/0371 (unmaintained, informational)

- New with this change: pulled in on Linux by `keyring` 4.2.0's default Secret Service store
  (`zbus-secret-service-keyring-store` → `zbus`). `cargo audit` reports them as *unmaintained* warnings,
  not vulnerabilities (CI `desktop-linux`, "6 allowed warnings found", 0 vulnerabilities).
- Not linked on macOS/Windows. Alternative if this must be zero: the `dbus-secret-service` store
  (links the system `libdbus`). Re-check when `keyring`/`zbus` publish a release on the maintained crates.
- Decision: accepted, informational; tracked here.
