import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { installHardening } from "./hardening";
import { renderPdf } from "./pdf";
import { render, renderAllowed, renderDenied, type ViewState } from "./views";

installHardening();

const root = document.getElementById("app") as HTMLElement;
const actions = {
  pickFile: () => void invoke("pick_file"),
  // Deletes the cached login session from the OS keystore (native side).
  signOut: () => void invoke("sign_out"),
  // Registers this device's key (native side; tenant of the last opened file).
  enrollDevice: () => void invoke("enroll_device"),
};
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
void refresh();
