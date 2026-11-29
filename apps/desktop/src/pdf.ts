import * as pdfjs from "pdfjs-dist";
// Worker is bundled locally by Vite and served from the app origin.
import workerUrl from "pdfjs-dist/build/pdf.worker.min.mjs?url";
import type { PdfRenderer } from "./views";

pdfjs.GlobalWorkerOptions.workerSrc = workerUrl;

const MAX_PAGES = 500;

export const renderPdf: PdfRenderer = async (target, bytes) => {
  // pdf.js may transfer the buffer to its worker; give it a private copy so
  // the caller can zero its own.
  const data = bytes.slice();
  const task = pdfjs.getDocument({
    data,
    useWasm: false, // CSP has no wasm-unsafe-eval
    useWorkerFetch: false, // no fetches from the worker
    enableXfa: false,
    disableAutoFetch: true,
    disableStream: true,
    disableRange: true,
    stopAtErrors: false,
    useSystemFonts: true,
  });
  const doc = await task.promise;
  let cancelled = false;
  const pageCount = Math.min(doc.numPages, MAX_PAGES);
  for (let n = 1; n <= pageCount && !cancelled; n++) {
    const page = await doc.getPage(n);
    const viewport = page.getViewport({ scale: 1.5 });
    const canvas = document.createElement("canvas");
    canvas.className = "bb-page";
    canvas.width = Math.floor(viewport.width);
    canvas.height = Math.floor(viewport.height);
    canvas.setAttribute("aria-label", `Page ${n} of ${doc.numPages}`);
    canvas.setAttribute("role", "img");
    canvas.draggable = false;
    target.appendChild(canvas);
    // Canvas only: no text layer and no annotation layer, so no selectable
    // text, no links and no form scripts reach the DOM.
    await page.render({ canvas, viewport, annotationMode: pdfjs.AnnotationMode.DISABLE }).promise;
    page.cleanup();
  }
  return () => {
    cancelled = true;
    for (const c of Array.from(target.querySelectorAll("canvas"))) {
      c.width = 0;
      c.height = 0;
    }
    void task.destroy();
  };
};
