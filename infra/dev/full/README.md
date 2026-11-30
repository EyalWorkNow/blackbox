# Whole-system local demo (`make demo-up`)

DEV ONLY: synthetic users and data, generated throwaway secrets, everything on 127.0.0.1. Never load real data.

```
make demo-up       # one command; several minutes (the identity provider is the slow part)
make demo-status   # what is running, readiness, URLs
make demo-down     # stop and remove containers; keeps the generated CA/keys/passwords (DEMO_PURGE=1 deletes them)
```
Options for `make demo-up`: `DEMO_DESKTOP_SETTINGS=1` writes the desktop app's `settings.json`; `DEMO_TRUST_CA=1` adds the
stack's development CA to your login keychain (macOS asks for your password); `DEMO_SEED_HOOK=<script>` seeds synthetic data.

## What runs (one stack, one identity provider, one database)
| Part | Where | Notes |
|---|---|---|
| Identity provider (Keycloak, realm `blackbox`) | https://localhost:19080/auth/realms/blackbox (TLS front → 19082) | clients `bb-portal` (web app), `bb-desktop` (desktop app: audiences gateway + control API), `bb-dev-cli`, `bb-ent-admin`; users alice, bob, carol, dave, erin |
| PostgreSQL: main database + revocation ledger | 127.0.0.1:19003 (TLS) | one database shared by the control API and the key-release authority |
| Rollback anchor (RustFS Object Lock WORM + dev signer) | 127.0.0.1:19005 | checked by the key-release authority, its reconciler and the control API |
| Key gateway (+ OpenTDF platform/KAS behind it) | https://localhost:19000 (TLS front → 19006) | what the desktop app calls for key release and device enrollment |
| Key-release authority (`bbkasdecide`) + reconciler | https://localhost:19002 (mTLS) | device binding required |
| Control API + Data Pool web app | https://localhost:19030 (TLS front, `infra/dev/full/tlsproxy`) | DPoP required; readiness http://127.0.0.1:19031/readyz |
| Supervisor console roles | database | tenant kill switch + audit view of the web app's security console |
| OpenBao (dev server) | http://127.0.0.1:19040 | for the secrets broker; see limits |
| Sandbox prerequisites | `$STATE/bin/linux` | `bbinit`, `bbfwd` built for the Docker VM |

Start order: identity provider + database → realm and ledger + anchor bootstrap → key-release authority, reconciler, gateway,
platform → OpenTDF policy → OpenBao → accounts (erin's memberships through the ledger, console roles) → control API + TLS front
→ readiness (`/readyz` 200 and the TLS origin answers) → seed hook. Each step stops the run on failure with its log path.

## People (all synthetic; passwords and erin's authenticator secret in `infra/dev/full/.state/CREDENTIALS.md`)
erin — administrator of tenants A and B: use her in the web app (grants, revocation, security console; she has an
authenticator code for step-up). dave — administrator who approves desktop devices. alice, bob (tenant A), carol (tenant B).

## Desktop app
The built app (`BLACKBOX Viewer.app`) reads `~/Library/Application Support/dev.blackbox.viewer/settings.json`. `make demo-up`
writes the right file to `infra/dev/full/.state/desktop-settings.json` and prints the one-line install command
(or use `DEMO_DESKTOP_SETTINGS=1`). It points to the TLS origins above, client `bb-desktop` and the stack's CA file.
A device must be enrolled by the app and approved by a tenant administrator (dave) before a document opens.

## Browser trust (two CAs)
Everything a person or the desktop app talks to (19080, 19000, 19030) is served by `infra/dev/full/tlsproxy` with a
certificate from the **demo CA** (`public-ca.sh`). That CA is **name-constrained** (critical `nameConstraints`: permitted
`DNS:localhost`, `IP:127.0.0.1/32`, `IP:::1/128`, nothing else), so trusting it in the keychain cannot be abused to
intercept any other site; Go's x509 verification refuses a certificate it signs for `example.com`
(`TestPublicCAIsNameConstrained`, which fails when the constraint is removed). Its key is 0600 in `.state/public-ca`.
The stack's internal CA (container names `keycloak`, `control`, `db`, client identities) never leaves `.state/ent/tls` and is
never meant to be trusted by a person. Either accept the browser warning once per site, or trust the demo CA (printed
command, or `DEMO_TRUST_CA=1`; undo: `security delete-certificate -c "BLACKBOX local demo CA (localhost only)"`).
`DEMO_PURGE=1 make demo-down` deletes both CAs.

## Seed hook contract
`DEMO_SEED_HOOK` (default `infra/dev/full/seed-demo.sh` when present and executable) runs once after readiness with
`DEMO_ENV_FILE` pointing to a 0600 file with: `DEMO_WEB_URL`, `DEMO_IDP_ISSUER`, `DEMO_CA_FILE` (demo CA: every https URL
above), `DEMO_DB_CA_FILE` (internal CA: PostgreSQL TLS only), `DEMO_GATEWAY_URL`, the
Keycloak admin URL/user/password, tenant ids, database address and owner/ledger-writer passwords, the scope key file, the
Enterprise env file and the credentials file. A seed must create data through the control API where an API exists.

## Limits (honest)
- Local simulation of separate trust domains: one operator holds the WORM credentials, the anchor seed, the CA key and the
  OpenBao root token.
- The secrets broker is a library on main (no service): OpenBao runs, but nothing is provisioned in it; `bbidissuer` is not
  started (it also needs a second OS user). `make e2e` exercises broker, issuer and sandbox end to end.
- The control API is HTTP on loopback behind a dev TLS front (no native TLS listener).
- Existing environments are unchanged: `make ent-demo`, `make e2e`, `make pool-demo-up` (the former Data Pool-only `demo-up`).
