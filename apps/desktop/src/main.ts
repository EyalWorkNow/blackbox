import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { installHardening } from "./hardening";
import { renderPdf } from "./pdf";
import { render, renderAllowed, renderDenied, renderSettings, type SettingsData, type ViewState } from "./views";

installHardening();

const root = document.getElementById("app") as HTMLElement;
const actions = {
  pickFile: () => void invoke("pick_file"),
  // Deletes the cached login session from the OS keystore (native side).
  signOut: () => void invoke("sign_out"),
  // Registers this device's key (native side; tenant of the last opened file).
  enrollDevice: () => void invoke("enroll_device"),
  loadCatalog: () => void invoke("load_catalog"),
  uploadDocument: (tenantId: string, assetId: string) => void invoke("upload_document", { tenant_id: tenantId, asset_id: assetId }),
  openRemote: (tenantId: string, assetId: string) => void invoke("open_remote", { tenant_id: tenantId, asset_id: assetId }),
  showSettings: () => void showSettings(true),
};

async function showSettings(cancellable: boolean): Promise<void> {
  const data = await invoke<SettingsData>("get_settings");
  shownKey = "settings";
  renderSettings(root, data, {
    pickCa: () => invoke<string>("pick_ca_file"),
    // On success the app restarts with the new settings.
    save: (v) => invoke("save_settings", v),
    ...(cancellable ? { cancel: () => { shownKey = ""; void refresh(); } } : {}),
  });
}
let shownKey = "";

async function refresh(): Promise<void> {
  const state = await invoke<ViewState>("get_state");
  const key = `${state.generation}:${state.status}`;
  if (key === shownKey) return;
  shownKey = key;
  if (state.status !== "allowed") {
    render(root, state, actions);
    return;
  }
  try {
    const buf = await invoke<ArrayBuffer>("take_document", { token: state.token });
    // A newer open may have started while we fetched; drop stale bytes.
    if (shownKey !== key) return;
    await renderAllowed(root, state, new Uint8Array(buf), renderPdf);
  } catch {
    if (shownKey === key) renderDenied(root, { reason_code: "UNSUPPORTED_FORMAT", capture: state.capture }, actions);
  }
}

void listen("bb://state", () => void refresh());
// Not configured yet (installed app, first run): the settings screen comes first.
void invoke<SettingsData>("get_settings").then((s) => (s.configured ? refresh() : showSettings(false)));
