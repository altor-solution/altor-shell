// Region compare for the visual gate. Shapes are compared pixel by pixel; inside the mockup's text boxes only the
// "ink" (glyph pixels) is compared by its bounding box and mean colour, because Chrome and Slint rasterize glyphs
// differently; motion frames are compared as 8x8 cell means of the shape pixels, their text judged by ink the same way.
import { makeImage } from './visual-gate-png.mjs';

/** Text boxes are widened by this many px on each side to hold glyph overhang and anti-aliasing. */
export const TEXT_INFLATE = 2;
/** A pixel counts as ink when its luminance differs from the box background by more than this. */
export const INK_CONTRAST = 40;
const CELL = 8;
const MAX_LISTED = 20;

const lum = (r, g, b) => 0.2126 * r + 0.7152 * g + 0.0722 * b;

/** `[x, y, w, h]` or `{x, y, w, h}` → integer `{x0, y0, x1, y1}` (exclusive) clipped to the image. */
function clipRect(r, w, h, inflate = 0) {
  const [x, y, rw, rh] = Array.isArray(r) ? r : [r.x, r.y, r.w, r.h];
  const x0 = Math.max(0, Math.floor(x - inflate)), y0 = Math.max(0, Math.floor(y - inflate));
  const x1 = Math.min(w, Math.ceil(x + rw + inflate)), y1 = Math.min(h, Math.ceil(y + rh + inflate));
  return x1 > x0 && y1 > y0 ? { x0, y0, x1, y1 } : null;
}

function fillMask(mask, w, r, value) {
  for (let y = r.y0; y < r.y1; y++) mask.fill(value, y * w + r.x0, y * w + r.x1);
}

function checkSizes(a, b) {
  if (a.width !== b.width || a.height !== b.height) {
    throw new Error(`size mismatch: mockup ${a.width}x${a.height}, app ${b.width}x${b.height}`);
  }
}

/** 1 where the scene compares (inside `region` when given), 0 under masks. */
function areaMask(w, h, region, masks) {
  const mask = new Uint8Array(w * h);
  if (region && region.length) {
    for (const r of region) { const c = clipRect(r, w, h); if (c) fillMask(mask, w, c, 1); }
  } else {
    mask.fill(1);
  }
  for (const m of masks || []) { const c = clipRect(m.rect ?? m, w, h); if (c) fillMask(mask, w, c, 0); }
  return mask;
}

/** A box's ink cut is at most this share of its peak contrast, so thin text in a dimmed layer (Chrome draws it in
 * grayscale and lighter) still counts its strokes. */
export const INK_PEAK_SHARE = 0.35;
/** The share of a box's ink, most contrasted first, whose mean is its colour: the fully covered stroke pixels. Chrome
 * tints the rest of an 11-20 px glyph with subpixel colour (calibrate-text: the more-contrasted half still differs by
 * up to 11 levels per channel, the most-contrasted tenth by up to 4), which would hide an 8-level colour change. */
export const INK_CORE = 0.1;

/**
 * Background (per-channel median of the box outline) and ink stats of one side inside box `r`. Ink is every pixel whose
 * luminance differs from the background by more than min(`INK_CONTRAST`, `INK_PEAK_SHARE` x the box's peak contrast);
 * its colour is the mean of the glyph core (`INK_CORE`): Chrome's subpixel fringe and the anti-aliased edges are left
 * out. `centre` is the box's contrast-weighted centre over every pixel: it stays put however the edges anti-alias.
 * `own` (`{cover, raw}`, optional): a pixel outside the box's own unwidened rect `raw` that lies in another judged box's
 * rect (`cover`) is that box's glyph, judged there: it is left out of this box's peak, centre and ink, on both sides.
 */
function inkOf(img, r, own) {
  const { width: w, data } = img;
  const other = own ? (x, y) => own.cover[y * w + x] === 1 && (x < own.raw.x0 || x >= own.raw.x1 || y < own.raw.y0 || y >= own.raw.y1) : () => false;
  const ring = [[], [], []];
  const push = (x, y) => { const i = (y * w + x) * 4; ring[0].push(data[i]); ring[1].push(data[i + 1]); ring[2].push(data[i + 2]); };
  for (let x = r.x0; x < r.x1; x++) { push(x, r.y0); push(x, r.y1 - 1); }
  for (let y = r.y0 + 1; y < r.y1 - 1; y++) { push(r.x0, y); push(r.x1 - 1, y); }
  const median = (v) => { v.sort((p, q) => p - q); return v[v.length >> 1]; };
  const bg = ring.map(median);
  const bgLum = lum(bg[0], bg[1], bg[2]);
  const contrast = (i) => Math.abs(lum(data[i], data[i + 1], data[i + 2]) - bgLum);
  let peak = 0, mass = 0, mx = 0, my = 0;
  for (let y = r.y0; y < r.y1; y++) {
    for (let x = r.x0; x < r.x1; x++) {
      if (other(x, y)) continue;
      const c = contrast((y * w + x) * 4);
      peak = Math.max(peak, c); mass += c; mx += c * x; my += c * y;
    }
  }
  const cut = Math.min(INK_CONTRAST, INK_PEAK_SHARE * peak);
  const ink = [];
  let x0 = Infinity, y0 = Infinity, x1 = -1, y1 = -1;
  for (let y = r.y0; y < r.y1; y++) {
    for (let x = r.x0; x < r.x1; x++) {
      if (other(x, y)) continue;
      const i = (y * w + x) * 4;
      const c = contrast(i);
      if (c <= cut) continue;
      ink.push([c, i]);
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
    }
  }
  if (!ink.length) return { bg, ink: 0 };
  ink.sort((p, q) => q[0] - p[0]);
  const core = ink.slice(0, Math.ceil(ink.length * INK_CORE));
  const sum = [0, 0, 0];
  for (const [, i] of core) for (let k = 0; k < 3; k++) sum[k] += data[i + k];
  return { bg, ink: ink.length, box: [x0, y0, x1 + 1, y1 + 1], centre: [mx / mass, my / mass], colour: sum.map((v) => Math.round(v / core.length)) };
}

/** 8-connected clusters of set pixels in `diff`: `{count, box: [x0, y0, x1, y1]}` each, largest first. */
export function clusters(diff, w, h) {
  const seen = new Uint8Array(w * h);
  const stack = new Int32Array(w * h);
  const out = [];
  for (let s = 0; s < diff.length; s++) {
    if (!diff[s] || seen[s]) continue;
    let top = 0, count = 0, x0 = w, y0 = h, x1 = 0, y1 = 0;
    stack[top++] = s; seen[s] = 1;
    while (top) {
      const p = stack[--top];
      const x = p % w, y = (p - x) / w;
      count++;
      if (x < x0) x0 = x; if (x > x1) x1 = x; if (y < y0) y0 = y; if (y > y1) y1 = y;
      for (let dy = -1; dy <= 1; dy++) {
        const ny = y + dy;
        if (ny < 0 || ny >= h) continue;
        for (let dx = -1; dx <= 1; dx++) {
          const nx = x + dx;
          if (nx < 0 || nx >= w) continue;
          const q = ny * w + nx;
          if (diff[q] && !seen[q]) { seen[q] = 1; stack[top++] = q; }
        }
      }
    }
    out.push({ count, box: [x0, y0, x1 + 1, y1 + 1] });
  }
  return out.sort((a, b) => b.count - a.count);
}

function shade(base, mask) {
  const { width: w, height: h, data } = base;
  const out = makeImage(w, h);
  for (let p = 0; p < w * h; p++) {
    const i = p * 4;
    const g = lum(data[i], data[i + 1], data[i + 2]) * (mask[p] ? 0.4 : 0.15);
    out.data[i] = g; out.data[i + 1] = g; out.data[i + 2] = mask[p] ? g : g + 40; out.data[i + 3] = 255;
  }
  return out;
}

function outline(img, r, rgb) {
  const { width: w, data } = img;
  const put = (x, y) => { const i = (y * w + x) * 4; data[i] = rgb[0]; data[i + 1] = rgb[1]; data[i + 2] = rgb[2]; };
  for (let x = r.x0; x < r.x1; x++) { put(x, r.y0); put(x, r.y1 - 1); }
  for (let y = r.y0; y < r.y1; y++) { put(r.x0, y); put(r.x1 - 1, y); }
}

/**
 * The boxes judged by ink whose centre lies in the compared `area`, `{t, r, raw}` each: the mockup's text and icon boxes
 * (widened by `TEXT_INFLATE`, `raw` their own rect) and the scene's `aa` rects (as given, `kind: 'aa'`, no `raw`).
 */
function textBoxesIn(textBoxes, area, w, h, aa) {
  const boxes = [];
  const add = (t, r, raw) => {
    if (!r) return;
    const cx = Math.min(w - 1, (r.x0 + r.x1) >> 1), cy = Math.min(h - 1, (r.y0 + r.y1) >> 1);
    if (area[cy * w + cx]) boxes.push({ t, r, raw });
  };
  for (const t of textBoxes || []) add(t, clipRect(t, w, h, TEXT_INFLATE), clipRect(t, w, h));
  for (const a of aa || []) add({ kind: 'aa', text: 'aa' }, clipRect(a.rect, w, h));
  return boxes;
}

/**
 * Boxes whose ink differs: missing on one side, its bounding box off, or its colour. Text: an edge may be `inkBox` px
 * off, a left or right edge `inkBoxPerPx` px more per px of ink width (text measures longer runs a little differently
 * in Slint); colour within `inkColour`. Icons and `aa` rects are shapes: every edge within `iconInkBox`, the centre
 * within `iconInkCentre`, colour within `iconInkColour`. An icon box is judged against `iconMock` when given (the
 * board rasterized on the CPU, as the app rasterizes its icons), every other box against `mock`.
 */
function inkFails(mock, app, boxes, th, iconMock) {
  const fails = [];
  // Each judged text and icon box's own rect: the widening of a one-character box reaches into its neighbour's glyph,
  // which the neighbour's box judges. `aa` rects lie over shapes, not glyphs: they neither own nor give up pixels.
  const cover = new Uint8Array(mock.width * mock.height);
  for (const { raw } of boxes) if (raw) fillMask(cover, mock.width, raw, 1);
  for (const { t, r, raw } of boxes) {
    const own = raw ? { cover, raw } : null;
    const m = inkOf(t.kind === 'icon' && iconMock ? iconMock : mock, r, own), p = inkOf(app, r, own);
    let reason = null;
    if (!m.ink && !p.ink) continue;
    if (!m.ink || !p.ink) {
      reason = m.ink ? 'ink missing in the app' : 'ink in the app only';
    } else {
      const shape = t.kind === 'icon' || t.kind === 'aa';
      const yTol = shape ? th.iconInkBox : th.inkBox;
      const xTol = shape ? th.iconInkBox : th.inkBox + th.inkBoxPerPx * (m.box[2] - m.box[0]);
      const dx = Math.max(Math.abs(m.box[0] - p.box[0]), Math.abs(m.box[2] - p.box[2]));
      const dy = Math.max(Math.abs(m.box[1] - p.box[1]), Math.abs(m.box[3] - p.box[3]));
      const dc = Math.max(...m.colour.map((v, k) => Math.abs(v - p.colour[k])));
      const dm = Math.max(Math.abs(m.centre[0] - p.centre[0]), Math.abs(m.centre[1] - p.centre[1]));
      if (dx > xTol || dy > yTol) reason = `ink box off by ${Math.max(dx, dy)}px`;
      else if (shape && dm > th.iconInkCentre) reason = `ink centre off by ${dm.toFixed(2)}px`;
      else if (dc > (shape ? th.iconInkColour : th.inkColour)) reason = `ink colour off by ${dc}`;
    }
    if (reason) fails.push({ text: String(t.text ?? '').slice(0, 80), kind: t.kind ?? 'text', box: [r.x0, r.y0, r.x1, r.y1], reason, mockInk: m.box ?? null, appInk: p.box ?? null, mockColour: m.colour ?? null, appColour: p.colour ?? null });
  }
  return fails;
}

/**
 * Compares a static scene. `opts`: `textBoxes` (mockup DOM boxes `{x, y, w, h, text, kind?}`), `masks` (`{rect}`),
 * `aa` (`{rect}` judged as an icon box), `iconMock` (the same mockup frame rasterized on the CPU: the reference of
 * the icon boxes' ink), `region` (list of rects; none = whole image), `tolerance`, `clusterMin`,
 * `totalMax` (percent of compared pixels), `inkBox` (px), `inkBoxPerPx`, `inkColour` (per channel), `iconInkBox`,
 * `iconInkCentre`, `iconInkColour`. Returns the verdict, the failures and a diff image.
 */
export function compareStatic(mock, app, opts) {
  checkSizes(mock, app);
  const { width: w, height: h } = mock;
  const { tolerance, clusterMin, totalMax } = opts;
  const area = areaMask(w, h, opts.region, opts.masks);

  // Text boxes whose centre lies in the compared area are judged by ink; their pixels leave the pixel compare.
  const boxes = textBoxesIn(opts.textBoxes, area, w, h, opts.aa);
  const pix = new Uint8Array(area);
  for (const { r } of boxes) fillMask(pix, w, r, 0);

  const diff = new Uint8Array(w * h);
  let compared = 0, diffPixels = 0;
  const a = mock.data, b = app.data;
  for (let p = 0; p < w * h; p++) {
    if (!pix[p]) continue;
    compared++;
    const i = p * 4;
    if (Math.abs(a[i] - b[i]) > tolerance || Math.abs(a[i + 1] - b[i + 1]) > tolerance || Math.abs(a[i + 2] - b[i + 2]) > tolerance) {
      diff[p] = 1; diffPixels++;
    }
  }
  const all = clusters(diff, w, h);
  const failing = all.filter((c) => c.count >= clusterMin);
  const totalPct = compared ? (diffPixels / compared) * 100 : 0;

  const textFails = inkFails(mock, app, boxes, opts, opts.iconMock);

  const reasons = [];
  if (failing.length) reasons.push(`${failing.length} pixel cluster(s) of >= ${clusterMin}px`);
  if (totalPct > totalMax) reasons.push(`${totalPct.toFixed(4)}% of pixels differ (max ${totalMax}%)`);
  if (textFails.length) reasons.push(`${textFails.length} text box(es)`);

  const image = shade(mock, area);
  for (let p = 0; p < w * h; p++) {
    if (!diff[p]) continue;
    const i = p * 4;
    image.data[i] = 255; image.data[i + 1] = 150; image.data[i + 2] = 0;
  }
  for (const c of failing) {
    const [x0, y0, x1, y1] = c.box;
    for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) {
      const p = y * w + x;
      if (diff[p]) { const i = p * 4; image.data[i] = 255; image.data[i + 1] = 0; image.data[i + 2] = 0; }
    }
  }
  const failedBoxes = new Set(textFails.map((f) => f.box.join(',')));
  for (const { r } of boxes) outline(image, r, failedBoxes.has([r.x0, r.y0, r.x1, r.y1].join(',')) ? [255, 0, 255] : [0, 110, 60]);

  return {
    pass: reasons.length === 0,
    reasons,
    compared,
    diffPixels,
    totalPct,
    maxCluster: all.length ? all[0].count : 0,
    clusters: failing.slice(0, MAX_LISTED),
    textFails,
    failCount: failing.length + textFails.length + (totalPct > totalMax ? 1 : 0),
    image,
  };
}

/**
 * Compares one motion frame by 8x8 cell means. `opts`: `region`, `masks`, `motionTolerance` (per channel mean),
 * `motionThreshold` (percent of compared cells allowed to differ), and as for a static scene `textBoxes` (the
 * frame's mockup DOM boxes), `aa`, `iconMock` and the ink thresholds: text, icon and `aa` pixels leave the cell means
 * and are judged by ink.
 */
export function compareCells(mock, app, opts) {
  checkSizes(mock, app);
  const { width: w, height: h } = mock;
  const area = areaMask(w, h, opts.region, opts.masks);
  const boxes = textBoxesIn(opts.textBoxes, area, w, h, opts.aa);
  const textFails = boxes.length ? inkFails(mock, app, boxes, opts, opts.iconMock) : [];
  for (const { r } of boxes) fillMask(area, w, r, 0);
  const image = shade(mock, area);
  const cells = [];
  let compared = 0;
  for (let cy = 0; cy < h; cy += CELL) {
    for (let cx = 0; cx < w; cx += CELL) {
      let n = 0;
      const sa = [0, 0, 0], sb = [0, 0, 0];
      for (let y = cy; y < Math.min(h, cy + CELL); y++) {
        for (let x = cx; x < Math.min(w, cx + CELL); x++) {
          const p = y * w + x;
          if (!area[p]) continue;
          n++;
          const i = p * 4;
          for (let k = 0; k < 3; k++) { sa[k] += mock.data[i + k]; sb[k] += app.data[i + k]; }
        }
      }
      if (!n) continue;
      compared++;
      const d = Math.max(...sa.map((v, k) => Math.abs(v - sb[k]) / n));
      if (d > opts.motionTolerance) {
        cells.push({ box: [cx, cy, Math.min(w, cx + CELL), Math.min(h, cy + CELL)], delta: Math.round(d) });
        for (let y = cy; y < Math.min(h, cy + CELL); y++) for (let x = cx; x < Math.min(w, cx + CELL); x++) {
          const i = (y * w + x) * 4;
          image.data[i] = Math.min(255, image.data[i] + 160);
        }
      }
    }
  }
  const pct = compared ? (cells.length / compared) * 100 : 0;
  const reasons = [];
  if (pct > opts.motionThreshold) reasons.push(`${cells.length} of ${compared} cells differ (${pct.toFixed(2)}%, max ${opts.motionThreshold}%)`);
  if (textFails.length) reasons.push(`${textFails.length} text box(es): ${textFails.slice(0, 3).map((f) => `"${f.text}" ${f.reason}`).join(', ')}`);
  const pass = reasons.length === 0;
  return {
    pass,
    reasons,
    cellsCompared: compared,
    cellsDiffer: cells.length,
    cellPct: pct,
    cells: cells.sort((x, y) => y.delta - x.delta).slice(0, MAX_LISTED),
    textFails,
    failCount: pass ? 0 : 1,
    image,
  };
}

/** Mockup and app side by side. */
export function sideBySide(mock, app) {
  checkSizes(mock, app);
  const { width: w, height: h } = mock;
  const out = makeImage(w * 2, h);
  for (let y = 0; y < h; y++) {
    out.data.set(mock.data.subarray(y * w * 4, (y + 1) * w * 4), y * w * 8);
    out.data.set(app.data.subarray(y * w * 4, (y + 1) * w * 4), y * w * 8 + w * 4);
  }
  return out;
}
