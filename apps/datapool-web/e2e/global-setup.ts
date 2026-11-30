// Company onboarding is an operator step (no API exists for it: tenants are
// created by the schema owner, never by the API process). The journey starts
// from it: provision.sh creates two fresh companies with their first owner.
import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { poolDir, stateFile } from "./env";

function provision(slug: string, owner: string, extra: Record<string, string> = {}): string {
  const out = execFileSync("bash", [path.join(poolDir, "provision.sh"), "tenant", slug, owner], {
    env: { ...process.env, ...extra },
    encoding: "utf8",
  });
  const m = out.match(/tenant ([0-9a-f-]{36})/);
  if (!m) throw new Error(`provision.sh: no tenant id in output`);
  return m[1];
}

export default function globalSetup() {
  const run = randomBytes(3).toString("hex");
  const acmeSlug = `acme-${run}`;
  const globexSlug = `globex-${run}`;
  const acme = provision(acmeSlug, "acme-admin", { BB_TOMBSTONE_RETENTION: "0 seconds" });
  const globex = provision(globexSlug, "globex-admin");
  mkdirSync(path.dirname(stateFile), { recursive: true });
  writeFileSync(stateFile, JSON.stringify({ run, acmeSlug, globexSlug, acme, globex }));
}
