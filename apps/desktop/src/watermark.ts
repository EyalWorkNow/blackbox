// WATER-01: dynamic overlay naming the signed-in user, the device (enrolled key id),
// a per-view session id and the current time, at a varying position. A deterrent
// and a trace aid, not an access control (a camera or a cropped capture defeats it).

export interface WatermarkOptions {
  sessionId: string;
  user?: string;
  device?: string;
  intervalMs?: number;
  now?: () => Date;
  random?: () => number; // [0,1)
}

export function cryptoRandom(): number {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0]! / 0x1_0000_0000;
}

/** Position in percent, kept inside [5,85] so the label stays visible. */
export function nextPosition(random: () => number): { leftPct: number; topPct: number } {
  const clamp = (v: number) => 5 + Math.min(Math.max(v, 0), 0.999999) * 80;
  return { leftPct: clamp(random()), topPct: clamp(random()) };
}

export function watermarkText(sessionId: string, at: Date, user = "", device = ""): string {
  const who = user ? `${user} · ` : "";
  const dev = device ? `device ${device} · ` : "";
  return `BLACKBOX · ${who}${dev}session ${sessionId} · ${at.toISOString()}`;
}

export function startWatermark(container: HTMLElement, opts: WatermarkOptions): () => void {
  const now = opts.now ?? (() => new Date());
  const random = opts.random ?? cryptoRandom;
  const layer = document.createElement("div");
  layer.className = "bb-watermark-layer";
  layer.setAttribute("aria-hidden", "true");
  layer.dataset.testid = "watermark";

  // Faint tiled copies plus one moving, more visible copy.
  const tiles: HTMLElement[] = [];
  for (let i = 0; i < 6; i++) {
    const t = document.createElement("div");
    t.className = "bb-watermark-tile";
    t.style.top = `${8 + i * 15}%`;
    t.style.left = `${(i % 2) * 30 + 5}%`;
    tiles.push(t);
    layer.appendChild(t);
  }
  const mover = document.createElement("div");
  mover.className = "bb-watermark-mover";
  layer.appendChild(mover);
  container.appendChild(layer);

  const tick = () => {
    const text = watermarkText(opts.sessionId, now(), opts.user, opts.device);
    for (const t of tiles) t.textContent = text;
    mover.textContent = text;
    const p = nextPosition(random);
    mover.style.left = `${p.leftPct}%`;
    mover.style.top = `${p.topPct}%`;
  };
  tick();
  const id = setInterval(tick, opts.intervalMs ?? 5000);
  return () => {
    clearInterval(id);
    layer.remove();
  };
}
