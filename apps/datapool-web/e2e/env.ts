import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const poolDir = process.env.BB_POOL_DIR ?? path.resolve(here, "../../../infra/dev/datapool");
export const stateFile = path.join(here, ".state", "run.json");

export type RunState = { run: string; acmeSlug: string; globexSlug: string; acme: string; globex: string };
export const state = (): RunState => JSON.parse(readFileSync(stateFile, "utf8"));

// Synthetic dev users (kc-setup.sh); passwords and TOTP secrets are generated
// per machine into the git-ignored secrets/users.env and read at run time.
export function users(): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of readFileSync(path.join(poolDir, "secrets", "users.env"), "utf8").split("\n")) {
    const i = line.indexOf("=");
    if (i > 0) out[line.slice(0, i)] = line.slice(i + 1).trim();
  }
  return out;
}
