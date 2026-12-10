// Behaviour tests of the visual gate and the motion check: node --test scripts/visual-gate.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { cloneImage, decodePng, encodePng, makeImage } from './visual-gate-png.mjs';
import { TEXT_INFLATE, compareCells, compareStatic } from './visual-gate-compare.mjs';
import { runMotionCheck } from './motion-check.mjs';
import { LEG_GAP_MS, PIN_PULSE_JS, PULSE_PIN_MS, TEXT_BOXES_JS, launchChrome, motionFrames } from './visual-gate-cdp.mjs';
import { applyRequests, captureArgs, captureClock, checkInventory, exitCode, loadManifest, parseRequests, regressions } from './visual-gate.mjs';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULTS = { tolerance: 6, clusterMin: 6, totalMax: 0.02, inkBox: 1, inkBoxPerPx: 0, inkColour: 10, iconInkBox: 0, iconInkCentre: 0.5, iconInkColour: 10, motionTolerance: 10, motionThreshold: 0.5 };
/** The thresholds the gate ships with. */
const SHIPPED = loadManifest().defaults;
const BG = [36, 41, 48, 255];

function rect(img, x, y, w, h, rgb) {
  for (let yy = y; yy < y + h; yy++) for (let xx = x; xx < x + w; xx++) img.data.set([...rgb, 255], (yy * img.width + xx) * 4);
}

/** A page with a bordered panel and a bright button: the shapes the gate must judge exactly. */
function page(panelX = 40) {
  const img = makeImage(400, 300, BG);
  rect(img, panelX, 40, 200, 120, [60, 66, 75]);
  rect(img, panelX, 40, 200, 1, [90, 96, 105]);
  rect(img, 280, 200, 80, 30, [96, 205, 255]);
  return img;
}

function tmpdir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'visual-gate-test-'));
}

test('identical pages pass', () => {
  const r = compareStatic(page(), page(), DEFAULTS);
  assert.equal(r.pass, true);
  assert.equal(r.diffPixels, 0);
});

test('a panel shifted by 1 px fails', () => {
  const r = compareStatic(page(40), page(41), DEFAULTS);
  assert.equal(r.pass, false);
  assert.ok(r.clusters.length > 0);
});

test('a difference under a mask is ignored', () => {
  const app = page();
  rect(app, 280, 200, 80, 30, [255, 0, 0]);
  assert.equal(compareStatic(page(), app, DEFAULTS).pass, false);
  assert.equal(compareStatic(page(), app, { ...DEFAULTS, masks: [{ rect: [275, 195, 90, 40], reason: 'test' }] }).pass, true);
});

test('a region excludes a difference outside it, but not one inside it', () => {
  const app = page();
  rect(app, 280, 200, 80, 30, [255, 0, 0]);
  assert.equal(compareStatic(page(), app, { ...DEFAULTS, region: [[0, 0, 260, 180]] }).pass, true);
  assert.equal(compareStatic(page(), app, { ...DEFAULTS, region: [[260, 180, 140, 120]] }).pass, false);
});

/** Draws "glyphs" of a word: vertical strokes inside the box at x..x+40. */
function word(img, x, y, pattern) {
  pattern.forEach((on, i) => { if (on) rect(img, x + i * 4, y, 2, 12, [228, 230, 234]); });
}

test('a glyph-only difference inside a text box passes; a 2 px ink-box shift fails', () => {
  const box = { x: 100, y: 200, w: 44, h: 14, text: 'word' };
  const mock = page();
  word(mock, 100, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  const glyphs = page();
  word(glyphs, 100, 201, [1, 0, 1, 1, 0, 1, 1, 1, 0, 1, 1]);
  const r1 = compareStatic(mock, glyphs, { ...DEFAULTS, textBoxes: [box] });
  assert.equal(r1.pass, true, r1.reasons.join('; '));
  const shifted = page();
  word(shifted, 102, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  const r2 = compareStatic(mock, shifted, { ...DEFAULTS, textBoxes: [box] });
  assert.equal(r2.pass, false);
  assert.match(r2.textFails[0].reason, /ink box/);
});

test('text that is missing in the app fails', () => {
  const box = { x: 100, y: 200, w: 44, h: 14, text: 'word' };
  const mock = page();
  word(mock, 100, 201, [1, 1, 1, 1]);
  const r = compareStatic(mock, page(), { ...DEFAULTS, textBoxes: [box] });
  assert.equal(r.pass, false);
  assert.match(r.textFails[0].reason, /missing/);
});

test('motion frames: small noise passes, a displaced panel fails', () => {
  const noisy = cloneImage(page());
  for (let i = 0; i < noisy.data.length; i += 4) noisy.data[i] = Math.min(255, noisy.data[i] + 3);
  assert.equal(compareCells(page(), noisy, DEFAULTS).pass, true);
  assert.equal(compareCells(page(40), page(56), DEFAULTS).pass, false);
});

test('motion frames treat text as static scenes do: other glyphs in a box pass, a 1 px panel shift still fails', () => {
  const box = { x: 100, y: 200, w: 44, h: 14, text: 'word' };
  const mock = page();
  word(mock, 100, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  // The same word rasterized heavier (3 px strokes): its ink box and colour still match.
  const glyphs = page();
  [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1].forEach((on, i) => { if (on) rect(glyphs, 100 + i * 4, 201, 3, 12, [228, 230, 234]); });
  assert.equal(compareCells(mock, glyphs, DEFAULTS).pass, false, 'without its text box the glyph change fails the cells');
  const r1 = compareCells(mock, glyphs, { ...DEFAULTS, textBoxes: [box] });
  assert.equal(r1.pass, true, r1.reasons.join('; '));
  // The bright button 1 px to the right, in a region round the button and the word: a shape outside every text box.
  const shiftedPanel = page();
  rect(shiftedPanel, 280, 200, 1, 30, BG.slice(0, 3));
  rect(shiftedPanel, 360, 200, 1, 30, [96, 205, 255]);
  word(shiftedPanel, 100, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  const region = [[96, 180, 280, 60]];
  assert.equal(compareCells(mock, glyphs, { ...DEFAULTS, region, textBoxes: [box] }).pass, true);
  const r2 = compareCells(mock, shiftedPanel, { ...DEFAULTS, region, textBoxes: [box] });
  assert.equal(r2.pass, false);
  const shiftedText = page();
  word(shiftedText, 102, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  const r3 = compareCells(mock, shiftedText, { ...DEFAULTS, textBoxes: [box] });
  assert.equal(r3.pass, false);
  assert.match(r3.textFails[0].reason, /ink box/);
});

/** An icon: a 1.75 px-like ring drawn as a 12x12 square outline with a fainter anti-aliased edge outside it. */
function icon(img, x, y, edge = 70) {
  rect(img, x - 1, y - 1, 14, 14, [edge, edge, edge + 5]);
  rect(img, x, y, 12, 12, [200, 204, 210]);
  rect(img, x + 2, y + 2, 8, 8, BG.slice(0, 3));
}

test('an icon is judged by its ink: other edge anti-aliasing passes, a 1 or 2 px shift fails', () => {
  const box = { x: 300, y: 60, w: 12, h: 12, text: 'icon', kind: 'icon' };
  const mock = page();
  icon(mock, 300, 60);
  const heavier = page();
  icon(heavier, 300, 60, 62);
  const r1 = compareStatic(mock, heavier, { ...SHIPPED, textBoxes: [box] });
  assert.equal(r1.pass, true, r1.reasons.join('; '));
  const moved = page();
  icon(moved, 302, 60);
  const r2 = compareStatic(mock, moved, { ...SHIPPED, textBoxes: [box] });
  assert.equal(r2.pass, false);
  assert.ok(r2.textFails.some((f) => f.kind === 'icon' && /ink box/.test(f.reason)), JSON.stringify(r2.textFails));
  const nudged = page();
  icon(nudged, 301, 60);
  const r3 = compareStatic(mock, nudged, { ...SHIPPED, textBoxes: [box] });
  assert.equal(r3.pass, false);
  assert.ok(r3.textFails.some((f) => f.kind === 'icon'), JSON.stringify(r3.textFails));
});

test('an icon is judged against the CPU-rasterized board, text against the default one; a real icon change still fails', () => {
  // The default board's GPU raster draws the icon's strokes 20 levels darker than the CPU raster the app matches, and
  // the CPU raster draws the word 10 levels lighter than the default board the text thresholds were measured on.
  const iconBox = { x: 300, y: 60, w: 12, h: 12, text: 'icon', kind: 'icon' };
  const wordBox = { x: 100, y: 200, w: 44, h: 14, text: 'word' };
  const strokes = [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1];
  const draw = ({ iconAt = 300, stroke = [200, 204, 210], text = [228, 230, 234], glyph = 'ring' } = {}) => {
    const img = page();
    if (glyph === 'ring') {
      rect(img, iconAt, 60, 12, 2, stroke); rect(img, iconAt, 70, 12, 2, stroke); rect(img, iconAt, 60, 2, 12, stroke); rect(img, iconAt + 10, 60, 2, 12, stroke);
    } else {
      // Another glyph in the same box: an "L".
      rect(img, iconAt, 60, 2, 12, stroke); rect(img, iconAt, 70, 12, 2, stroke);
    }
    strokes.forEach((on, i) => { if (on) rect(img, 100 + i * 4, 201, 2, 12, text); });
    return img;
  };
  const gpu = draw({ stroke: [180, 184, 190] });
  const cpu = draw({ text: [238, 240, 244] });
  const opts = { ...SHIPPED, textBoxes: [iconBox, wordBox], iconMock: cpu };
  const app = draw();
  const plain = compareStatic(gpu, app, { ...opts, iconMock: undefined });
  assert.ok(plain.textFails.some((f) => f.kind === 'icon' && /ink colour/.test(f.reason)), 'against the GPU board the icon differs');
  const r1 = compareStatic(gpu, app, opts);
  assert.equal(r1.pass, true, r1.reasons.join('; ') + JSON.stringify(r1.textFails));
  const r2 = compareStatic(gpu, draw({ text: [238, 240, 244] }), opts);
  assert.ok(r2.textFails.some((f) => f.text === 'word' && /ink colour/.test(f.reason)), 'text is still judged against the GPU board');
  const moved = compareStatic(gpu, draw({ iconAt: 302 }), opts);
  assert.ok(moved.textFails.some((f) => f.kind === 'icon' && /ink box/.test(f.reason)), JSON.stringify(moved.textFails));
  const tinted = compareStatic(gpu, draw({ stroke: [208, 212, 218] }), opts);
  assert.ok(tinted.textFails.some((f) => f.kind === 'icon' && /ink colour/.test(f.reason)), JSON.stringify(tinted.textFails));
  const other = compareStatic(gpu, draw({ glyph: 'L' }), opts);
  assert.ok(other.textFails.some((f) => f.kind === 'icon'), JSON.stringify(other.textFails));
  // Motion frames judge their icons the same way.
  assert.equal(compareCells(gpu, app, opts).textFails.length, 0);
  assert.ok(compareCells(gpu, draw({ iconAt: 302 }), opts).textFails.some((f) => f.kind === 'icon'));
});

test('text whose colour is 8 levels off fails', () => {
  const box = { x: 100, y: 200, w: 44, h: 14, text: 'word' };
  const mock = page();
  word(mock, 100, 201, [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1]);
  const app = page();
  [1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 1].forEach((on, i) => { if (on) rect(app, 100 + i * 4, 201, 2, 12, [236, 238, 242]); });
  const r = compareStatic(mock, app, { ...SHIPPED, textBoxes: [box] });
  assert.equal(r.pass, false);
  assert.match(r.textFails[0].reason, /ink colour/);
});

test('a long text line may end a little off in proportion to its length, not more', () => {
  const W = 300;
  const tol = SHIPPED.inkBox + SHIPPED.inkBoxPerPx * W;
  const box = { x: 20, y: 250, w: W + Math.ceil(tol) + 4, h: 14, text: 'long line' };
  const line = (w) => { const img = makeImage(400, 300, BG); rect(img, 20, 251, w, 12, [228, 230, 234]); return img; };
  const mock = line(W);
  const r1 = compareStatic(mock, line(W + Math.floor(tol)), { ...SHIPPED, textBoxes: [box] });
  assert.equal(r1.pass, true, r1.reasons.join('; '));
  const r2 = compareStatic(mock, line(W + Math.floor(tol) + 1), { ...SHIPPED, textBoxes: [box] });
  assert.equal(r2.pass, false);
  assert.match(r2.textFails[0].reason, /ink box/);
});

test("a one-character box is judged on its own glyph, not on the neighbour's glyph its widening reaches", () => {
  // "Connected · 11 min": the green word ends 1 px before the dot's box, so the dot's widened box takes in its last
  // stroke. The word ending 1 px shorter in the app is within the word's tolerance and must not fail the dot.
  const word = { x: 100, y: 200, w: 40, h: 14, text: 'Connected' };
  const dot = { x: 141, y: 200, w: 4, h: 14, text: '·' };
  const draw = (lastStroke, dotX, dotRgb = [150, 155, 165]) => {
    const img = page();
    for (let x = 100; x < 136; x += 4) rect(img, x, 201, 2, 12, [96, 205, 140]);
    rect(img, lastStroke, 201, 2, 12, [96, 205, 140]);
    rect(img, dotX, 206, 2, 2, dotRgb);
    return img;
  };
  const mock = draw(138, 142);
  const opts = { ...SHIPPED, textBoxes: [word, dot] };
  const r1 = compareStatic(mock, draw(137, 142), opts);
  assert.equal(r1.pass, true, r1.reasons.join('; ') + JSON.stringify(r1.textFails));
  // The dot itself still counts: 8 levels lighter, or 3 px over towards the word.
  const r2 = compareStatic(mock, draw(138, 142, [158, 163, 173]), opts);
  assert.ok(r2.textFails.some((f) => f.text === '·' && /ink colour/.test(f.reason)), JSON.stringify(r2.textFails));
  const r3 = compareStatic(mock, draw(138, 139), opts);
  assert.ok(r3.textFails.some((f) => f.text === '·' && /ink box/.test(f.reason)), JSON.stringify(r3.textFails));
});

test('an aa rect is judged as a shape: other edge levels pass, a 2 px move fails', () => {
  const dot = (img, x, edge) => { rect(img, x - 1, 100, 8, 6, [edge, edge, edge]); rect(img, x, 99, 6, 8, [edge, edge, edge]); rect(img, x, 100, 6, 6, [96, 205, 255]); };
  const aa = [{ rect: [40, 90, 30, 26], reason: 'test' }];
  const mock = page(); dot(mock, 50, 60);
  const lighter = page(); dot(lighter, 50, 68);
  assert.equal(compareStatic(mock, lighter, DEFAULTS).pass, false, 'outside an aa rect the edge difference fails');
  const r1 = compareStatic(mock, lighter, { ...SHIPPED, aa });
  assert.equal(r1.pass, true, r1.reasons.join('; '));
  const moved = page(); dot(moved, 52, 60);
  assert.equal(compareStatic(mock, moved, { ...SHIPPED, aa }).pass, false);
});

test('two-leg motion: enter 100 % and exit 0 % are distinct frames on both sides', () => {
  const scene = { name: 'm', kind: 'motion', page: 'motion-menu', trigger: { enter: 'a()', exit: 'b()' }, frames: { enter: 160, exit: 120 } };
  const [enter, exit] = motionFrames(scene);
  assert.equal(enter.frames.at(-1).ms, 160);
  assert.equal(exit.frames[0].ms, 160 + LEG_GAP_MS);
  assert.ok(LEG_GAP_MS > 0);
  const args = captureArgs(scene, { dataRoot: 'd', out: 'o' });
  const ms = args[args.indexOf('-Frames') + 1].split(',').map(Number);
  assert.ok(ms.includes(160) && ms.includes(160 + LEG_GAP_MS));
});

test('zeroBeforeFire: only the named legs grab their 0 % frame before the fire, and a bad flag is refused', () => {
  const scene = { name: 'm', kind: 'motion', owner: 'o', route: 'hosts', page: 'motion-scheme', trigger: { enter: 'a()', exit: 'b()' }, frames: { enter: 260, exit: 260 } };
  const before = (s) => {
    const args = captureArgs(s, { dataRoot: 'd', out: 'o' });
    return args.includes('-BeforeFire') ? args[args.indexOf('-BeforeFire') + 1].split(',').map(Number) : [];
  };
  assert.deepEqual(before(scene), []);
  assert.deepEqual(before({ ...scene, zeroBeforeFire: true }), [0, 260 + LEG_GAP_MS]);
  assert.deepEqual(before({ ...scene, zeroBeforeFire: ['enter'] }), [0]);
  assert.deepEqual(before({ ...scene, zeroBeforeFire: ['exit'] }), [260 + LEG_GAP_MS]);
  const dir = tmpdir();
  const real = JSON.parse(fs.readFileSync(path.join(DIR, 'visual-gate.scenes.json'), 'utf8'));
  for (const [flag, kind] of [[['exit'], 'one-leg'], ['yes', 'motion'], [[], 'motion'], [true, 'static']]) {
    const s = kind === 'one-leg' ? { ...scene, trigger: { enter: 'a()' }, frames: { enter: 260 } } : { ...scene, kind };
    const file = path.join(dir, 'm.json');
    fs.writeFileSync(file, JSON.stringify({ ...real, scenes: [{ ...s, zeroBeforeFire: flag }] }));
    assert.throws(() => loadManifest(file), /zeroBeforeFire/, `${JSON.stringify(flag)} on ${kind}`);
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

test('the screenshot harness fires the exit leg after the same gap as the gate', () => {
  const rust = fs.readFileSync(path.join(DIR, '..', 'src', 'screenshot_harness.rs'), 'utf8');
  const m = rust.match(/const LEG_GAP_MS: u64 = (\d+);/);
  assert.ok(m, 'LEG_GAP_MS missing in src/screenshot_harness.rs');
  assert.equal(Number(m[1]), LEG_GAP_MS);
});

test('text boxes: text under an opaque layer is dropped; text under a scrim or a ring and uncovered text stay', async () => {
  const dir = tmpdir();
  const file = path.join(dir, 'page.html');
  fs.writeFileSync(file, `<!doctype html><body style="margin:0;background:#242930;color:#fff;font:14px sans-serif">
<div id="under" style="position:absolute;left:20px;top:20px">under</div>
<div style="position:fixed;left:0;top:0;width:200px;height:60px;background:#1b1f25;pointer-events:none"></div>
<div style="position:absolute;left:20px;top:100px">free</div>
<div style="position:absolute;left:20px;top:160px">ringed</div>
<div style="position:absolute;left:10px;top:150px;width:120px;height:40px;border:2px solid #60cdff;pointer-events:none"></div>
<div style="position:absolute;left:20px;top:220px">dimmed</div>
<div style="position:fixed;left:0;top:210px;width:200px;height:40px;background:rgba(0,0,0,.55)"></div>
<svg class="i" width="16" height="16" viewBox="0 0 24 24" style="position:absolute;left:300px;top:100px"><path d="M4 4h16v16H4z" stroke="#fff" fill="none"/></svg>
</body>`);
  const browser = await launchChrome();
  try {
    const { cdp } = browser;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    const loaded = cdp.once('Page.loadEventFired', sessionId);
    await cdp.send('Page.navigate', { url: pathToFileURL(file).href }, sessionId);
    await loaded;
    const r = await cdp.send('Runtime.evaluate', { expression: TEXT_BOXES_JS, returnByValue: true }, sessionId);
    const got = r.result.value.map((b) => `${b.kind ?? 'text'}:${b.text}`).sort();
    assert.deepEqual(got, ['icon:icon', 'text:dimmed', 'text:free', 'text:ringed']);
  } finally {
    await browser.close();
  }
});

test('the board holds its pulse rings faded out at one time of their loop, also one added later, and leaves other loops running', async () => {
  const dir = tmpdir();
  const file = path.join(dir, 'page.html');
  fs.writeFileSync(file, `<!doctype html><style>@keyframes pulse{0%{transform:scale(1);opacity:.7}70%,100%{transform:scale(2.1);opacity:0}}
@keyframes spin{to{transform:rotate(360deg)}}
.dot,.st i{position:relative;display:inline-block;width:8px;height:8px}
.dot.on::after{content:"";position:absolute;inset:-2.5px;border:2px solid green;animation:pulse 2.4s ease-out infinite}
.st.on i::after{content:"";position:absolute;inset:-3px;border:1.5px solid green;animation:pulse 2.2s ease-out infinite}
.spin{display:inline-block;width:8px;height:8px;animation:spin .8s linear infinite}</style>
<body><span class="dot on"></span><span class="spin"></span><span class="st on" id="st"></span></body>`);
  const browser = await launchChrome();
  try {
    const { cdp } = browser;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    const loaded = cdp.once('Page.loadEventFired', sessionId);
    await cdp.send('Page.navigate', { url: pathToFileURL(file).href }, sessionId);
    await loaded;
    const run = async (expression) => (await cdp.send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
    await run('new Promise((r) => setTimeout(() => r(true), 300))');
    await run(PIN_PULSE_JS);
    await run(`(() => { document.getElementById('st').appendChild(document.createElement('i')); return true; })()`);
    await run('new Promise((r) => setTimeout(() => r(true), 300))');
    const state = await run(`document.getAnimations().map((a) => { const c = a.effect.getComputedTiming();
      return { name: a.animationName, state: a.playState, t: Math.round(c.progress * c.duration), opacity: getComputedStyle(a.effect.target, a.effect.pseudoElement).opacity }; })`);
    const pulses = state.filter((a) => a.name === 'pulse');
    assert.equal(pulses.length, 2, JSON.stringify(state));
    for (const p of pulses) assert.deepEqual([p.state, p.t, p.opacity], ['paused', PULSE_PIN_MS, '0'], JSON.stringify(state));
    assert.equal(state.find((a) => a.name === 'spin').state, 'running');
  } finally {
    await browser.close();
  }
});

test('the app holds its pulse rings at the time the gate holds the board\'s, and only when the harness pins them', () => {
  const theme = fs.readFileSync(path.join(DIR, '..', 'ui', 'theme.slint'), 'utf8');
  const m = theme.match(/out property <duration> pulse-clock: pulse-pinned \? (\d+)ms : clock;/);
  assert.ok(m, 'pulse-clock missing in ui/theme.slint');
  assert.equal(Number(m[1]), PULSE_PIN_MS);
  assert.match(theme, /in property <bool> pulse-pinned;/, 'the pin is off unless set');
});

test("a capture's time limit leaves out its wait for another run's capture lock", () => {
  const clock = captureClock(0);
  clock.line('foreground: already', 1000);
  assert.equal(clock.used(5000), 5000);
  clock.line('capture lock: waiting', 6000);
  assert.equal(clock.used(600000), 6000, 'the wait is not counted while it lasts');
  clock.line('capture lock: held', 606000);
  assert.equal(clock.used(616000), 16000);
  // A "held" with no wait before it changes nothing.
  clock.line('capture lock: held (abandoned)', 617000);
  assert.equal(clock.used(620000), 20000);
});

test('text boxes: text half under an opaque card keeps its uncovered part only, the card keeps its own text', async () => {
  const dir = tmpdir();
  const file = path.join(dir, 'page.html');
  fs.writeFileSync(file, `<!doctype html><body style="margin:0;background:#242930;color:#fff;font:14px sans-serif">
<div id="page" style="position:absolute;left:20px;top:100px;white-space:nowrap">Add the items of a backup to this vault</div>
<div style="position:fixed;left:150px;top:80px;width:300px;height:80px;background:#2b3038"><span style="position:absolute;left:10px;top:22px">Include</span></div>
</body>`);
  const browser = await launchChrome();
  try {
    const { cdp } = browser;
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
    await cdp.send('Page.enable', {}, sessionId);
    const loaded = cdp.once('Page.loadEventFired', sessionId);
    await cdp.send('Page.navigate', { url: pathToFileURL(file).href }, sessionId);
    await loaded;
    const r = await cdp.send('Runtime.evaluate', { expression: TEXT_BOXES_JS, returnByValue: true }, sessionId);
    const page = r.result.value.find((b) => b.text.startsWith('Add the items'));
    assert.ok(page, 'the half-covered line keeps a box');
    assert.equal(page.x, 20);
    // Widened by TEXT_INFLATE on the compare side, it must still end before the card's left edge (150).
    assert.ok(page.x + page.w + TEXT_INFLATE <= 150, JSON.stringify(page));
    assert.ok(page.w > 60, JSON.stringify(page));
    assert.ok(r.result.value.some((b) => b.text === 'Include'), 'the card text keeps its own box');
  } finally {
    await browser.close();
  }
});

test('PNG encode then decode keeps every pixel', () => {
  const img = page();
  img.data[7] = 17;
  const back = decodePng(encodePng(img));
  assert.equal(back.width, img.width);
  assert.equal(back.height, img.height);
  assert.deepEqual(back.data, img.data);
});

/** An RGB PNG whose rows use filter types 0-4 in turn, built independently of the codec. */
function rgbPngWithFilters(w, h, px) {
  const rows = [];
  const stride = w * 3;
  const pr = (x, y) => (y < 0 || x < 0 ? 0 : px[y * stride + x]);
  const paeth = (a, b, c) => { const p = a + b - c, pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c); return pa <= pb && pa <= pc ? a : pb <= pc ? b : c; };
  for (let y = 0; y < h; y++) {
    const ft = y % 5;
    const row = Buffer.alloc(stride + 1);
    row[0] = ft;
    for (let x = 0; x < stride; x++) {
      const v = px[y * stride + x], a = pr(x - 3, y), b = pr(x, y - 1), c = pr(x - 3, y - 1);
      const pred = [0, a, b, (a + b) >> 1, paeth(a, b, c)][ft];
      row[x + 1] = (v - pred) & 255;
    }
    rows.push(row);
  }
  const chunk = (type, body) => {
    const head = Buffer.alloc(8); head.writeUInt32BE(body.length, 0); head.write(type, 4, 'latin1');
    const crc = Buffer.alloc(4); crc.writeUInt32BE(zlib.crc32(body, zlib.crc32(type)) >>> 0, 0);
    return Buffer.concat([head, body, crc]);
  };
  const ihdr = Buffer.alloc(13); ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4); ihdr[8] = 8; ihdr[9] = 2;
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(Buffer.concat(rows))), chunk('IEND', Buffer.alloc(0))]);
}

test('PNG decode reads RGB rows of every filter type', () => {
  const w = 7, h = 10;
  const px = Array.from({ length: w * h * 3 }, (_, i) => (i * 37 + (i >> 3) * 11) & 255);
  const img = decodePng(rgbPngWithFilters(w, h, px));
  for (let p = 0; p < w * h; p++) {
    assert.deepEqual([...img.data.subarray(p * 4, p * 4 + 4)], [px[p * 3], px[p * 3 + 1], px[p * 3 + 2], 255]);
  }
});

test('PNG decode refuses an image it cannot read', () => {
  const png = encodePng(page());
  png[8 + 8 + 8] = 16; // IHDR bit depth, with the chunk CRC updated to match
  png.writeUInt32BE(zlib.crc32(png.subarray(12, 29)) >>> 0, 29);
  assert.throws(() => decodePng(png), /bit depth 16/);
});

function motionFixture({ duration, toastMs }) {
  const root = tmpdir();
  fs.mkdirSync(path.join(root, 'ui'));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'ui', 'menu.slint'), `export component Menu inherits Rectangle {
    // animate opacity { duration: 999ms; } is a comment
    animate opacity { duration: ${duration}; easing: Ease.out; }
}
`);
  fs.writeFileSync(path.join(root, 'src', 'overlay.rs'), `const TOAST_LIFETIME: Duration = Duration::from_millis(${toastMs});\n`);
  const spec = path.join(root, 'motion-spec.json');
  fs.writeFileSync(spec, JSON.stringify({ rows: [
    { id: 'menu-in', kind: 'slint', owner: 'plan-01-foundation', phase: 11, file: 'ui/menu.slint', component: 'Menu', property: 'opacity', token: 'd-menu-in', easing: 'Ease.out' },
    { id: 'toast-dwell', kind: 'rust', owner: 'plan-01-foundation', phase: 11, file: 'src/overlay.rs', constant: 'TOAST_LIFETIME', value: 2800 },
  ] }));
  return { root, spec };
}

test('motion-check flags a literal duration', () => {
  const { root, spec } = motionFixture({ duration: '300ms', toastMs: 2800 });
  const r = runMotionCheck({ root, spec, rulesOnly: true });
  assert.equal(r.violations.length, 1);
  assert.match(r.violations[0], /literal duration 300ms/);
});

test('motion-check passes code that matches its rows, and flags a Rust constant that differs from its row', () => {
  const ok = motionFixture({ duration: 'Theme.d-menu-in', toastMs: 2800 });
  assert.deepEqual(runMotionCheck({ root: ok.root, spec: ok.spec }).violations, []);
  const bad = motionFixture({ duration: 'Theme.d-menu-in', toastMs: 4000 });
  const r = runMotionCheck({ root: bad.root, spec: bad.spec });
  assert.equal(r.violations.length, 1);
  assert.match(r.violations[0], /TOAST_LIFETIME is 4000 ms, spec 2800 ms/);
});

test('motion-check filters rows by owner and phase', () => {
  const { root, spec } = motionFixture({ duration: 'Theme.d-menu-in', toastMs: 4000 });
  assert.equal(runMotionCheck({ root, spec, upto: 10 }).violations.length, 0);
  assert.equal(runMotionCheck({ root, spec, owner: 'plan-02-shell-sidebar' }).violations.length, 0);
  assert.equal(runMotionCheck({ root, spec, owner: 'plan-01-foundation' }).violations.length, 1);
});

test('motion-check exits 2 when the spec file is missing', () => {
  const { root } = motionFixture({ duration: 'Theme.d-menu-in', toastMs: 2800 });
  const r = spawnSync(process.execPath, [path.join(DIR, 'motion-check.mjs'), '--root', root, '--spec', path.join(root, 'nope.json')], { encoding: 'utf8' });
  assert.equal(r.status, 2, r.stderr);
});

const failing = (name, owner) => ({ name, owner, kind: 'static', status: 'fail', reasons: ['x'], diffPixels: 50, failCount: 1 });

test('a scene its owner lists as blocked is reported, not fatal', () => {
  const req = parseRequests(`# Foundation requests

## plan-03-hosts
requests:
- ui/controls.slint: Field needs a prefix slot
blocked:
- menu-host — waits on the Field prefix slot
`);
  const results = applyRequests([failing('menu-host', 'plan-03-hosts')], req);
  assert.equal(results[0].status, 'blocked');
  assert.equal(exitCode({ results }), 0);
});

test('a blocked entry under another plan does not excuse a failure', () => {
  const req = parseRequests('## plan-02-shell-sidebar\nblocked:\n- menu-host\n');
  const results = applyRequests([failing('menu-host', 'plan-03-hosts')], req);
  assert.equal(results[0].status, 'fail');
  assert.equal(exitCode({ results }), 1);
  assert.equal(exitCode({ results, reportOnly: true }), 0);
});

test('a baseline regression is fatal even in report-only mode', () => {
  const results = [failing('hosts-list', 'plan-03-hosts')];
  const regs = regressions(results, { scenes: { 'hosts-list': { status: 'pass', diffPixels: 0, failCount: 0 } } });
  assert.equal(regs.length, 1);
  assert.equal(exitCode({ results, regressions: regs, reportOnly: true }), 1);
});

test('a fixed shared frame that splits the content inside it into more, smaller clusters is not a regression', () => {
  const results = [{ ...failing('keygen', 'plan-04-keys-known-forwards'), failCount: 329, diffPixels: 81551 }];
  const regs = regressions(results, { scenes: { keygen: { status: 'fail', diffPixels: 106177, failCount: 305 } } });
  assert.deepEqual(regs, []);
});

test('more differing pixels than the baseline is a regression, however few the failures', () => {
  const results = [{ ...failing('files-menu', 'plan-05-files'), failCount: 35, diffPixels: 13576 }];
  const regs = regressions(results, { scenes: { 'files-menu': { status: 'fail', diffPixels: 13352, failCount: 77 } } });
  assert.equal(regs.length, 1);
  assert.match(regs[0], /differing px/);
});

test('a motion scene is worse when more cells differ over its frames', () => {
  const motion = (cells) => ({ ...failing('motion-menu', 'plan-01-foundation'), kind: 'motion', diffPixels: 0, diffCells: cells });
  const base = { scenes: { 'motion-menu': { status: 'fail', diffPixels: 0, failCount: 10, diffCells: 2000 } } };
  assert.deepEqual(regressions([motion(1500)], base), []);
  assert.equal(regressions([motion(2400)], base).length, 1);
});

test('a scene its owner lists as blocked is not counted as a regression', () => {
  const req = parseRequests('## plan-05-files\nblocked:\n- files-menu — waits on the harness anchor\n');
  const results = applyRequests([{ ...failing('files-menu', 'plan-05-files'), diffPixels: 20000 }], req);
  const regs = regressions(results, { scenes: { 'files-menu': { status: 'pass', diffPixels: 0, failCount: 0 } } });
  assert.deepEqual(regs, []);
  assert.equal(exitCode({ results, regressions: regs, reportOnly: true }), 0);
});

test('the inventory check finds missing sections, missing scene rows and citations past the end of a file', () => {
  const root = tmpdir();
  fs.writeFileSync(path.join(root, 'a.slint'), 'one\ntwo\nthree\n');
  const inv = path.join(root, 'inventory.md');
  const good = `## Root-cause groups\n\n## Token table\n\n## Manual motion checks\n\n## Per-screen rows\n| Scene | Cause |\n|---|---|\n| \`hosts-list\` | a.slint:2 |\n`;
  const manifest = { scenes: [{ name: 'hosts-list' }] };
  fs.writeFileSync(inv, good);
  assert.deepEqual(checkInventory(inv, manifest, root), []);
  fs.writeFileSync(inv, good.replace('## Token table\n', '').replace('a.slint:2', 'a.slint:9 and b.rs:1'));
  const problems = checkInventory(inv, { scenes: [{ name: 'hosts-list' }, { name: 'keychain' }] }, root);
  assert.ok(problems.some((p) => /Token table/.test(p)));
  assert.ok(problems.some((p) => /keychain/.test(p)));
  assert.ok(problems.some((p) => /a\.slint:9 .*past the end/.test(p)));
  assert.ok(problems.some((p) => /b\.rs:1 names a missing file/.test(p)));
});
