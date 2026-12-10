// Headless Chrome over the DevTools protocol for the visual gate: renders a mockup scene at 1440x900@1, replays its
// state script and input, collects the visible text boxes and takes screenshots; motion scenes run slowed (CSS at a
// tenth of the speed, every page timer stretched by the same factor) and are captured at offsets of each leg.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { setTimeout as sleep } from 'node:timers/promises';
import { decodePng } from './visual-gate-png.mjs';
import { TEXT_INFLATE } from './visual-gate-compare.mjs';

export const DEFAULT_CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
export const WIDTH = 1440;
export const HEIGHT = 900;
/** Motion legs run this many times slower than in the mockup. */
export const SLOW = 10;
/** A frame captured later than this (real ms) after its due time is a tool failure. */
export const FRAME_LATE_MS = 80;
const DEFAULT_SETTLE_MS = 200;
const DEFAULT_FRAMES = [0, 25, 50, 75, 100];

/** Multiplies every setTimeout / setInterval delay, installed before any page script runs. */
export function timerWrapperSource(factor) {
  return `(() => {
  const f = ${Number(factor)};
  const st = window.setTimeout, si = window.setInterval;
  window.setTimeout = function (fn, d, ...a) { return st.call(this, fn, (Number(d) || 0) * f, ...a); };
  window.setInterval = function (fn, d, ...a) { return si.call(this, fn, (Number(d) || 0) * f, ...a); };
})();`;
}

// Visible text as client rects: text nodes through Range.getClientRects, inputs through their content box, the board's
// icons (`svg.i`, kind "icon") through their box, each clipped to the viewport and to every overflow-clipping ancestor.
// A box is dropped when, hit-testing its centre, its corners and its edge middles (1 px in) with pointer-events forced
// on, a visible opaque element (a solid background or an image) that is neither its element nor a descendant or
// ancestor of it lies above each point: text under the lock screen, a menu, a dialog card or the drag ghost is not on
// screen. A box only partly covered is cut to its largest uncovered part beside each covering element's rect (pulled
// back TEXT_INFLATE px from it, so the widened box ends at the layer's edge and leaves no strip of cut glyphs to the
// pixel compare), and probed again: page text half under a dialog card is judged on its own visible glyphs, not on the
// card's. See-through layers (a scrim, a ring, an empty container) are looked through.
export const TEXT_BOXES_JS = `(() => {
  const vw = innerWidth, vh = innerHeight, out = [];
  const clipOf = (el) => {
    const c = { l: 0, t: 0, r: vw, b: vh };
    for (let a = el; a && a !== document.documentElement; a = a.parentElement) {
      const cs = getComputedStyle(a);
      if (cs.overflowX !== 'visible' || cs.overflowY !== 'visible') {
        const b = a.getBoundingClientRect();
        if (cs.overflowX !== 'visible') { c.l = Math.max(c.l, b.left); c.r = Math.min(c.r, b.right); }
        if (cs.overflowY !== 'visible') { c.t = Math.max(c.t, b.top); c.b = Math.min(c.b, b.bottom); }
      }
      if (cs.position === 'fixed') break;
    }
    return c;
  };
  const visible = (el) => el.checkVisibility({ opacityProperty: true, visibilityProperty: true });
  const els = [];
  const add = (r, c, text, el, kind) => {
    const l = Math.max(r.left, c.l), t = Math.max(r.top, c.t), rr = Math.min(r.right, c.r), b = Math.min(r.bottom, c.b);
    if (rr - l < 1 || b - t < 1) return;
    const x = Math.floor(l), y = Math.floor(t);
    out.push(kind ? { x, y, w: Math.ceil(rr) - x, h: Math.ceil(b) - y, text, kind } : { x, y, w: Math.ceil(rr) - x, h: Math.ceil(b) - y, text });
    els.push({ el, l, t, r: rr, b });
  };
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const text = n.textContent.trim();
    const el = n.parentElement;
    if (!text || !el || !visible(el)) continue;
    const range = document.createRange();
    range.selectNodeContents(n);
    const c = clipOf(el);
    for (const r of range.getClientRects()) add(r, c, text, el);
  }
  for (const el of document.querySelectorAll('svg.i')) {
    if (visible(el)) add(el.getBoundingClientRect(), clipOf(el), 'icon', el, 'icon');
  }
  for (const el of document.querySelectorAll('input, textarea')) {
    if (/^(checkbox|radio|hidden|range|color|file)$/.test(el.type) || !visible(el)) continue;
    const text = (el.value || el.placeholder || '').trim();
    if (!text) continue;
    const cs = getComputedStyle(el), r = el.getBoundingClientRect();
    const px = (v) => parseFloat(v) || 0;
    const box = {
      left: r.left + px(cs.borderLeftWidth) + px(cs.paddingLeft), top: r.top + px(cs.borderTopWidth) + px(cs.paddingTop),
      right: r.right - px(cs.borderRightWidth) - px(cs.paddingRight), bottom: r.bottom - px(cs.borderBottomWidth) - px(cs.paddingBottom),
    };
    add(box, clipOf(el), text, el);
  }
  const probe = document.createElement('style');
  probe.textContent = '*{pointer-events:auto!important}';
  document.head.appendChild(probe);
  const opaque = (e) => /^rgb\\(/.test(getComputedStyle(e).backgroundColor) || /^(IMG|CANVAS|VIDEO)$/.test(e.tagName);
  const coverOf = (el, x, y) => {
    for (const top of document.elementsFromPoint(x, y)) {
      if (!visible(top)) continue;
      if (top === el || el.contains(top) || top.contains(el)) return null;
      if (opaque(top)) return top;
    }
    return null;
  };
  const gap = ${TEXT_INFLATE};
  const keep = els.map((box, i) => {
    let { l, t, r, b } = box;
    for (let pass = 0; pass < 4; pass++) {
      const dx = Math.min(1, (r - l) / 4), dy = Math.min(1, (b - t) / 4), mx = (l + r) / 2, my = (t + b) / 2;
      const points = [[mx, my], [l + dx, t + dy], [r - dx, t + dy], [l + dx, b - dy], [r - dx, b - dy], [mx, t + dy], [mx, b - dy], [l + dx, my], [r - dx, my]];
      const covers = points.map(([x, y]) => coverOf(box.el, x, y));
      if (covers.every(Boolean)) return false;
      if (!covers.some(Boolean)) break;
      for (const c of new Set(covers.filter(Boolean))) {
        const k = c.getBoundingClientRect();
        const parts = [
          { l, t, r: Math.min(r, k.left - gap), b }, { l: Math.max(l, k.right + gap), t, r, b },
          { l, t, r, b: Math.min(b, k.top - gap) }, { l, t: Math.max(t, k.bottom + gap), r, b },
        ].filter((p) => p.r - p.l >= 1 && p.b - p.t >= 1);
        if (!parts.length) return false;
        ({ l, t, r, b } = parts.reduce((m, p) => ((p.r - p.l) * (p.b - p.t) > (m.r - m.l) * (m.b - m.t) ? p : m)));
      }
    }
    if (l !== box.l || t !== box.t || r !== box.r || b !== box.b) {
      const x = Math.floor(l), y = Math.floor(t);
      Object.assign(out[i], { x, y, w: Math.ceil(r) - x, h: Math.ceil(b) - y });
    }
    return true;
  });
  probe.remove();
  return out.filter((_, i) => keep[i]);
})()`;

const FINISH_ANIMATIONS_JS = `(() => {
  for (const a of document.getAnimations()) {
    try { if (a.effect && a.effect.getTiming().iterations !== Infinity) a.finish(); } catch {}
  }
  return true;
})()`;

const TWO_FRAMES_JS = 'new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))';

/** Minimal CDP client over one browser WebSocket with flattened target sessions. */
class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Set();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8'));
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject, method } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP ${method}: ${msg.error.message}`));
        else resolve(msg.result);
      } else if (msg.method) {
        for (const l of this.listeners) l(msg);
      }
    });
    ws.addEventListener('close', () => {
      for (const { reject, method } of this.pending.values()) reject(new Error(`CDP ${method}: connection closed`));
      this.pending.clear();
    });
  }

  send(method, params = {}, sessionId) {
    const id = this.nextId++;
    const msg = { id, method, params };
    if (sessionId) msg.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.ws.send(JSON.stringify(msg));
    });
  }

  /** Resolves with the first event `method` of `sessionId`, or rejects after `ms`. */
  once(method, sessionId, ms = 30000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.listeners.delete(l); reject(new Error(`timed out waiting for ${method}`)); }, ms);
      const l = (msg) => {
        if (msg.method !== method || msg.sessionId !== sessionId) return;
        clearTimeout(timer);
        this.listeners.delete(l);
        resolve(msg.params);
      };
      this.listeners.add(l);
    });
  }
}

async function waitForFile(file, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      const text = fs.readFileSync(file, 'utf8');
      if (text.includes('\n')) return text;
    } catch { /* not written yet */ }
    await sleep(50);
  }
  throw new Error(`Chrome did not write ${path.basename(file)} within ${ms} ms`);
}

/**
 * Starts headless Chrome with a throwaway profile. Call `close()` in a `finally`. Text is rasterised in grayscale
 * (`--disable-lcd-text`) as the app's Skia renderer draws it: with subpixel AA the board's "Keychain" ink carried a
 * mean |ΔR−ΔB| of 61 (max 125) against the app's 2.9, and with the switch 2.7. `cpuRaster`: the page is rasterized
 * on the CPU (`--disable-gpu-rasterization`), as the app rasterizes its icons; otherwise identical.
 */
export async function launchChrome({ chromePath, cpuRaster = false } = {}) {
  const exe = chromePath || process.env.CHROME_PATH || DEFAULT_CHROME;
  if (!fs.existsSync(exe)) throw new Error(`Chrome not found at ${exe} (set --chrome or CHROME_PATH)`);
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'altor-visual-gate-chrome-'));
  const proc = spawn(exe, [
    '--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
    `--window-size=${WIDTH},${HEIGHT}`, '--force-device-scale-factor=1', '--hide-scrollbars',
    '--force-color-profile=srgb', '--disable-lcd-text', '--no-first-run', '--no-default-browser-check',
    ...(cpuRaster ? ['--disable-gpu-rasterization'] : []), 'about:blank',
  ], { stdio: 'ignore' });
  let exited = false;
  proc.on('exit', () => { exited = true; });
  const cleanup = async () => {
    if (!exited) {
      proc.kill();
      for (let i = 0; i < 40 && !exited; i++) await sleep(50);
    }
    // A Chrome child process can hold a profile file a little past exit (EPERM): a leftover temp folder is not a gate
    // failure, so it is reported and the run goes on.
    try {
      fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (e) {
      console.warn(`visual-gate: warning: could not remove Chrome's temp profile ${profile}: ${e.code ?? e.message}`);
    }
  };
  try {
    const [port, wsPath] = (await waitForFile(path.join(profile, 'DevToolsActivePort'), 20000)).split(/\r?\n/);
    const ws = new WebSocket(`ws://127.0.0.1:${port.trim()}${wsPath.trim()}`);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', () => reject(new Error('cannot connect to Chrome DevTools')), { once: true });
    });
    const cdp = new Cdp(ws);
    const version = await cdp.send('Browser.getVersion');
    return {
      version: version.product,
      cdp,
      async close() {
        try { await Promise.race([cdp.send('Browser.close'), sleep(3000)]); } catch { /* already gone */ }
        try { ws.close(); } catch { /* already closed */ }
        await cleanup();
      },
    };
  } catch (e) {
    await cleanup();
    throw e;
  }
}

async function evaluate(cdp, sid, expression, what) {
  const r = await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sid);
  if (r.exceptionDetails) {
    const d = r.exceptionDetails;
    throw new Error(`${what} threw: ${d.exception?.description || d.text}`);
  }
  return r.result.value;
}

async function screenshot(cdp, sid) {
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', fromSurface: true }, sid);
  const img = decodePng(Buffer.from(data, 'base64'));
  if (img.width !== WIDTH || img.height !== HEIGHT) throw new Error(`screenshot is ${img.width}x${img.height}, expected ${WIDTH}x${HEIGHT}`);
  return img;
}

async function centreOf(cdp, sid, selector) {
  const r = await evaluate(cdp, sid, `(() => { const e = document.querySelector(${JSON.stringify(selector)});
    if (!e) return null; const b = e.getBoundingClientRect(); return { x: b.left + b.width / 2, y: b.top + b.height / 2 }; })()`, `input target ${selector}`);
  if (!r) throw new Error(`input target ${selector} matched nothing`);
  return r;
}

const MOUSE = { move: 'mouseMoved', down: 'mousePressed', up: 'mouseReleased' };

/**
 * Replays scene input. Each step: `{type: move|down|up|click|contextmenu|key|wait, x?, y?, at?, dx?, dy?, key?, ms?}`;
 * `at` is a selector whose centre (plus `dx`, `dy`) replaces x, y.
 */
async function replay(cdp, sid, steps, mouse) {
  for (const s of steps || []) {
    if (s.type === 'wait') { await sleep(s.ms ?? 0); continue; }
    if (s.type === 'key') {
      const key = s.key;
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key, code: key, windowsVirtualKeyCode: VK[key] ?? 0 }, sid);
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code: key, windowsVirtualKeyCode: VK[key] ?? 0 }, sid);
      continue;
    }
    let { x, y } = s;
    if (s.at) ({ x, y } = await centreOf(cdp, sid, s.at));
    x = (x ?? mouse.x) + (s.dx ?? 0);
    y = (y ?? mouse.y) + (s.dy ?? 0);
    mouse.x = x; mouse.y = y;
    const button = s.type === 'contextmenu' ? 'right' : 'left';
    if (s.type === 'click' || s.type === 'contextmenu') {
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none' }, sid);
      await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button, clickCount: 1 }, sid);
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button, clickCount: 1 }, sid);
    } else if (MOUSE[s.type]) {
      const down = s.type === 'down' || (s.type === 'move' && mouse.down);
      if (s.type === 'down') mouse.down = true;
      if (s.type === 'up') mouse.down = false;
      await cdp.send('Input.dispatchMouseEvent', {
        type: MOUSE[s.type], x, y, button: s.type === 'move' && !down ? 'none' : 'left', buttons: down ? 1 : 0, clickCount: s.type === 'move' ? 0 : 1,
      }, sid);
    } else {
      throw new Error(`unknown input step type "${s.type}"`);
    }
  }
}

const VK = { Enter: 13, Escape: 27, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40, Tab: 9, Backspace: 8, Delete: 46 };

/** Region list (`[x, y, w, h]` rects and/or selectors) resolved to rects in the mockup. */
async function resolveRegion(cdp, sid, region) {
  if (!region) return null;
  const items = Array.isArray(region) && region.length === 4 && region.every((v) => typeof v === 'number') ? [region] : [].concat(region);
  const out = [];
  for (const it of items) {
    if (Array.isArray(it)) { out.push(it); continue; }
    const rects = await evaluate(cdp, sid, `[...document.querySelectorAll(${JSON.stringify(it)})].map((e) => {
      const b = e.getBoundingClientRect(); const x = Math.floor(b.left), y = Math.floor(b.top);
      return [x, y, Math.ceil(b.right) - x, Math.ceil(b.bottom) - y]; }).filter((r) => r[2] > 0 && r[3] > 0)`, `region ${it}`);
    if (!rects.length) throw new Error(`region selector ${it} matched nothing visible`);
    out.push(...rects);
  }
  return out;
}

/** Opens a fresh page for one scene, navigates to the mockup and runs the scene's state script, overrides and input. */
async function openScene(cdp, mockup, scene, { slow, extraJs }) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId: sid } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const close = () => cdp.send('Target.closeTarget', { targetId }).catch(() => {});
  try {
    await cdp.send('Page.enable', {}, sid);
    await cdp.send('Runtime.enable', {}, sid);
    await cdp.send('Emulation.setDeviceMetricsOverride', { width: WIDTH, height: HEIGHT, deviceScaleFactor: 1, mobile: false }, sid);
    if (slow) {
      await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: timerWrapperSource(SLOW) }, sid);
      await cdp.send('Animation.enable', {}, sid);
      await cdp.send('Animation.setPlaybackRate', { playbackRate: 1 / SLOW }, sid);
    }
    const url = `${pathToFileURL(mockup).href}?scene=${encodeURIComponent(scene.name)}#${scene.route}${slow ? '' : '!'}`;
    const loaded = cdp.once('Page.loadEventFired', sid);
    const nav = await cdp.send('Page.navigate', { url }, sid);
    if (nav.errorText) throw new Error(`cannot open ${url}: ${nav.errorText}`);
    await loaded;
    await evaluate(cdp, sid, 'document.fonts.ready.then(() => true)', 'fonts');
    if (slow) await cdp.send('Animation.setPlaybackRate', { playbackRate: 1 / SLOW }, sid);
    if (scene.js) await evaluate(cdp, sid, scene.js, `scene ${scene.name} js`);
    for (const o of scene.overrides || []) await evaluate(cdp, sid, o.js, `scene ${scene.name} override`);
    if (extraJs) await evaluate(cdp, sid, extraJs, `scene ${scene.name} extra js`);
    const mouse = { x: 0, y: 0, down: false };
    await replay(cdp, sid, scene.input, mouse);
    if (scene.pointer) {
      const { x, y, down } = scene.pointer;
      await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none' }, sid);
      if (down) await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', buttons: 1, clickCount: 1 }, sid);
    }
    await sleep(scene.settleMs ?? DEFAULT_SETTLE_MS);
    await evaluate(cdp, sid, TWO_FRAMES_JS, 'settle');
    return { sid, close };
  } catch (e) {
    await close();
    throw e;
  }
}

/** Captures a static or hover scene: `{image, textBoxes, region}`. `extraJs` runs after the scene's own scripts. */
export async function captureStatic(browser, mockup, scene, extraJs) {
  const { cdp } = browser;
  const { sid, close } = await openScene(cdp, mockup, scene, { slow: false, extraJs });
  try {
    const textBoxes = await evaluate(cdp, sid, TEXT_BOXES_JS, 'text boxes');
    const region = await resolveRegion(cdp, sid, scene.region);
    const image = await screenshot(cdp, sid);
    return { image, textBoxes, region };
  } finally {
    await close();
  }
}

/**
 * Mockup ms between the end of the enter leg and the exit trigger, so enter 100 % and exit 0 % are two frames of two
 * states. The screenshot harness fires its exit leg after the same gap (`LEG_GAP_MS`, src/screenshot_harness.rs).
 */
export const LEG_GAP_MS = 50;

/**
 * Leg plan of a motion scene: `trigger: {enter, exit?}` scripts, `frames: {enter, exit?, at?}` leg durations in
 * mockup ms and the percent offsets. Frame `ms` = mockup time since the enter trigger; a leg's `start` = when it
 * fires (the exit leg `LEG_GAP_MS` after the enter leg ends).
 */
export function motionFrames(scene) {
  const at = scene.frames?.at || DEFAULT_FRAMES;
  const legs = [];
  let start = 0;
  for (const leg of ['enter', 'exit']) {
    const js = scene.trigger?.[leg];
    const dur = scene.frames?.[leg];
    if (!js || !(dur > 0)) continue;
    if (legs.length) start += LEG_GAP_MS;
    legs.push({ leg, js, dur, start, frames: at.map((pct) => ({ pct, ms: Math.round(start + (dur * pct) / 100) })) });
    start += dur;
  }
  return legs;
}

// Leg bookkeeping in the page: the animations running before a leg's trigger are not the leg's; each of the leg's
// animations keeps the timeline time it was first seen started (or created, while still pending).
const LEG_MARK_JS = '(() => { window.__vgPre = new Set(document.getAnimations()); window.__vgStart = new Map(); return true; })()';

/**
 * Pauses the animations the leg started and sets each to the frame's time `t` (mockup ms into the leg), so the
 * screenshot shows the CSS state at exactly that time however late it lands. Animations started with the trigger are set
 * to `t`, any started later (by a page timer) to `t` less their delay after the first. Returns the bookkeeping:
 * `{now, first, anims: [{name, el, start, t, progress}]}` (timeline ms), kept with the frame in the report.
 */
const seekLegJs = (t) => `(() => {
  const now = document.timeline.currentTime, start = window.__vgStart;
  const leg = document.getAnimations().filter((a) => !window.__vgPre.has(a) && a.animationName !== 'pulse');
  for (const a of leg) if (!start.has(a)) start.set(a, a.startTime ?? now);
  const first = Math.min(...leg.map((a) => start.get(a)));
  for (const a of leg) { a.pause(); a.currentTime = Math.max(0, ${Number(t)} - (start.get(a) - first)); }
  window.__vgPaused = leg;
  const el = (a) => { const e = a.effect && a.effect.target; return e ? e.tagName.toLowerCase() + (e.id ? '#' + e.id : '') + (typeof e.className === 'string' && e.className ? '.' + e.className.trim().split(/\\s+/).join('.') : '') : '?'; };
  return { now, first, anims: leg.map((a) => ({ name: a.animationName || a.transitionProperty || a.id || '?', el: el(a), start: start.get(a), t: a.currentTime, progress: a.effect ? a.effect.getComputedTiming().progress : null })) };
})()`;

/** Lets the paused animations run on: one at or past its end finishes (its end handlers run), the rest play. */
const RESUME_LEG_JS = `(() => {
  for (const a of window.__vgPaused || []) {
    const end = a.effect ? a.effect.getComputedTiming().endTime : 0;
    if (end !== Infinity && a.currentTime >= end) a.finish(); else a.play();
  }
  window.__vgPaused = [];
  return true;
})()`;

/**
 * Where a motion frame holds the status pulse rings (ms into their loop): past 70 % of both the 2.4 s and the 2.2 s
 * loop, where they have faded out. The screenshot harness holds the app's rings at the same time (`Theme.pulse-clock`,
 * ui/theme.slint). Held at their first keyframe instead (opacity .7), the two renderers' rings differed by 14-23
 * levels in six 8x8 cells of the sidebar and widened the avatar monograms' ink by 6 px; the rings at rest are judged in
 * every still capture.
 */
export const PULSE_PIN_MS = 2000;

/**
 * Holds the status pulse rings (`.dot.on::after`, `.st.on i::after`, keyframes `pulse`) at `PULSE_PIN_MS`, and starts
 * any ring a leg adds there too: the rings loop for ever, so a slowed frame caught them at whatever phase the page's
 * clock had reached and the app's at another. A leg's seek leaves them alone.
 */
export const PIN_PULSE_JS = `(() => {
  const s = document.createElement('style');
  s.textContent = '.dot.on::after,.st.on i::after{animation-play-state:paused!important;animation-delay:-${PULSE_PIN_MS}ms!important}';
  document.head.appendChild(s);
  for (const a of document.getAnimations()) if (a.animationName === 'pulse') { a.pause(); a.currentTime = 0; }
  return true;
})()`;

/** Captures a motion scene slowed down: `{frames: [{leg, pct, ms, image, seek, textBoxes}], region}`. */
export async function captureMotion(browser, mockup, scene) {
  const { cdp } = browser;
  const legs = motionFrames(scene);
  if (!legs.length) throw new Error(`motion scene ${scene.name} has no trigger/frames leg`);
  const { sid, close } = await openScene(cdp, mockup, scene, { slow: true });
  try {
    await evaluate(cdp, sid, FINISH_ANIMATIONS_JS, 'finish entry animations');
    await evaluate(cdp, sid, PIN_PULSE_JS, 'pin the pulse rings');
    const region = await resolveRegion(cdp, sid, scene.region);
    const frames = [];
    const tEnter = performance.now();
    for (const leg of legs) {
      const fireAt = tEnter + leg.start * SLOW;
      if (fireAt > performance.now()) await sleep(fireAt - performance.now());
      await evaluate(cdp, sid, LEG_MARK_JS, `${scene.name} ${leg.leg} mark`);
      const t0 = performance.now();
      await evaluate(cdp, sid, `(() => { ${leg.js}; return true; })()`, `scene ${scene.name} ${leg.leg} trigger`);
      for (const f of leg.frames) {
        const due = t0 + (leg.dur * SLOW * f.pct) / 100;
        const wait = due - performance.now();
        if (wait > 0) await sleep(wait);
        const late = performance.now() - due;
        if (late > FRAME_LATE_MS) throw new Error(`frame late: ${scene.name} ${leg.leg} ${f.pct}% captured ${Math.round(late)} ms after its time`);
        const seek = await evaluate(cdp, sid, seekLegJs((leg.dur * f.pct) / 100), `${scene.name} ${leg.leg} ${f.pct}% seek`);
        const image = await screenshot(cdp, sid);
        frames.push({ leg: leg.leg, pct: f.pct, ms: f.ms, image, seek, textBoxes: await evaluate(cdp, sid, TEXT_BOXES_JS, `${scene.name} ${leg.leg} ${f.pct}% text boxes`) });
        await evaluate(cdp, sid, RESUME_LEG_JS, `${scene.name} ${leg.leg} ${f.pct}% resume`);
      }
    }
    return { frames, region };
  } finally {
    await close();
  }
}
