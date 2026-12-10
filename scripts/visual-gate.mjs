#!/usr/bin/env node
// Visual gate: captures mockup scenes in headless Chrome, compares them with the app's captures and exits non-zero on
// any difference that is not a text-rasterizer artefact. The app is captured through scripts/capture-harness.ps1 (one
// fresh data root per scene, client area only) into <out>/app, unless --app-dir names captures to reuse.
//
//   node scripts/visual-gate.mjs [--scenes a,b] [--owner <plan-dir>] [--kind static|hover|motion] [--all-kinds]
//     [--strict] [--report-only] [--out DIR] [--app-dir DIR] [--baseline FILE] [--write-baseline FILE] [--self-test]
//     [--check-inventory FILE] [--requests FILE] [--mockup PATH] [--chrome PATH]
//
// Exit 0 pass · 1 a scene fails, a baseline regression or an incomplete inventory · 2 tool failure (Chrome, capture,
// PNG, size, frame late, missing artifact, bad manifest or arguments).
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cloneImage, decodePng, encodePng } from './visual-gate-png.mjs';
import { INK_CONTRAST, TEXT_INFLATE, compareCells, compareStatic, sideBySide } from './visual-gate-compare.mjs';
import { HEIGHT, SLOW, WIDTH, captureMotion, captureStatic, launchChrome, motionFrames } from './visual-gate-cdp.mjs';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
export const MANIFEST = path.join(SCRIPT_DIR, 'visual-gate.scenes.json');
const KINDS = ['static', 'hover', 'motion'];
const THRESHOLDS = ['tolerance', 'clusterMin', 'totalMax', 'inkBox', 'inkBoxPerPx', 'inkColour', 'iconInkBox', 'iconInkCentre', 'iconInkColour', 'motionTolerance', 'motionThreshold'];
const INVENTORY_SECTIONS = ['## Root-cause groups', '## Token table', '## Manual motion checks'];
const CAPTURE_SCRIPT = path.join(SCRIPT_DIR, 'capture-harness.ps1');
/** Longest one scene's app capture may take (launch, seed, settle, slowed frames), not counting the time it waits for
 * the machine-wide capture lock while another run captures. */
const CAPTURE_TIMEOUT_MS = 180000;

// ---------- arguments ----------

export function parseArgs(argv) {
  const o = { reportOnly: false, strict: false, allKinds: false, selfTest: false };
  const flags = { '--all-kinds': 'allKinds', '--strict': 'strict', '--report-only': 'reportOnly', '--self-test': 'selfTest' };
  const values = {
    '--scenes': 'scenes', '--owner': 'owner', '--kind': 'kind', '--out': 'out', '--app-dir': 'appDir', '--baseline': 'baseline',
    '--write-baseline': 'writeBaseline', '--check-inventory': 'inventory', '--requests': 'requests', '--mockup': 'mockup', '--chrome': 'chrome',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (flags[a]) { o[flags[a]] = true; continue; }
    if (!values[a]) throw new Error(`unknown argument ${a}`);
    if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
    o[values[a]] = argv[++i];
  }
  if (o.kind && !KINDS.includes(o.kind)) throw new Error(`--kind must be one of ${KINDS.join(', ')}`);
  if (o.scenes) o.scenes = o.scenes.split(',').map((s) => s.trim()).filter(Boolean);
  if (o.strict) o.allKinds = true;
  return o;
}

// ---------- locations ----------

function git(args, cwd = SCRIPT_DIR) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

/** The main checkout (holds the gitignored plans/ the mockup and the inventory live in), also from a worktree. */
export function mainCheckout() {
  return path.dirname(git(['rev-parse', '--path-format=absolute', '--git-common-dir']));
}

/** The checkout this script runs in: the code the gate judges. */
export function workRoot() {
  return git(['rev-parse', '--show-toplevel']);
}

function requireFile(file, what) {
  if (!fs.existsSync(file)) throw new Error(`${what} missing: ${file}`);
  return file;
}

// ---------- manifest ----------

/** Reads and validates the scene manifest; throws on anything malformed. */
export function loadManifest(file = MANIFEST) {
  requireFile(file, 'scene manifest');
  const m = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (typeof m.mockup !== 'string') throw new Error('manifest: "mockup" must be a path');
  if (!Array.isArray(m.size) || m.size[0] !== WIDTH || m.size[1] !== HEIGHT) throw new Error(`manifest: "size" must be [${WIDTH}, ${HEIGHT}]`);
  for (const k of THRESHOLDS) if (typeof m.defaults?.[k] !== 'number') throw new Error(`manifest: defaults.${k} must be a number`);
  if (!Array.isArray(m.scenes)) throw new Error('manifest: "scenes" must be a list');
  const names = new Set();
  for (const s of m.scenes) {
    const where = `manifest scene ${s.name ?? '?'}`;
    for (const k of ['name', 'kind', 'owner', 'route', 'page']) if (typeof s[k] !== 'string') throw new Error(`${where}: "${k}" must be a string`);
    if (names.has(s.name)) throw new Error(`${where}: duplicate name`);
    names.add(s.name);
    if (!KINDS.includes(s.kind)) throw new Error(`${where}: unknown kind ${s.kind}`);
    if (s.kind === 'hover' && !s.pointer) throw new Error(`${where}: a hover scene needs "pointer"`);
    if (s.kind === 'motion' && !motionFrames(s).length) throw new Error(`${where}: a motion scene needs "trigger.enter" and "frames.enter"`);
    if (s.zeroBeforeFire !== undefined) {
      const legs = s.kind === 'motion' ? motionFrames(s).map((l) => l.leg) : [];
      const named = s.zeroBeforeFire === true ? legs : s.zeroBeforeFire;
      if (!Array.isArray(named) || !named.length || named.some((l) => !legs.includes(l))) {
        throw new Error(`${where}: "zeroBeforeFire" must be true or a list of this motion scene's legs (${legs.join(', ') || 'none'})`);
      }
    }
    for (const mk of s.masks || []) if (!Array.isArray(mk.rect) || mk.rect.length !== 4) throw new Error(`${where}: mask needs "rect": [x, y, w, h]`);
    for (const a of s.aa || []) if (!Array.isArray(a.rect) || a.rect.length !== 4) throw new Error(`${where}: aa entry needs "rect": [x, y, w, h]`);
    for (const ov of s.overrides || []) if (typeof ov.js !== 'string') throw new Error(`${where}: override needs "js"`);
  }
  return m;
}

/** Scenes a run covers: `--scenes` names, else `--owner` (every kind), else `--kind` / `--all-kinds` / static. */
export function selectScenes(manifest, o) {
  if (o.scenes) {
    return o.scenes.map((n) => {
      const s = manifest.scenes.find((x) => x.name === n);
      if (!s) throw new Error(`unknown scene ${n}`);
      return s;
    });
  }
  let list = manifest.scenes;
  if (o.owner) {
    list = list.filter((s) => s.owner === o.owner);
    if (o.kind) list = list.filter((s) => s.kind === o.kind);
  } else if (o.kind) list = list.filter((s) => s.kind === o.kind);
  else if (!o.allKinds) list = list.filter((s) => s.kind === 'static');
  return list;
}

// ---------- requests ----------

/** `## <plan>` sections of the requests file → `Map(plan → {requests: [], blocked: Set(scene)})`. */
export function parseRequests(text) {
  const out = new Map();
  let cur = null, list = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    const h = line.match(/^##\s+(\S+)/);
    if (h) { cur = { requests: [], blocked: new Set() }; out.set(h[1], cur); list = null; continue; }
    if (!cur) continue;
    if (/^requests:\s*$/i.test(line)) { list = 'requests'; continue; }
    if (/^blocked:\s*$/i.test(line)) { list = 'blocked'; continue; }
    const item = line.match(/^[-*]\s+`?([^`\s]+)`?\s*(.*)$/);
    if (!item || !list) continue;
    if (list === 'blocked') cur.blocked.add(item[1]);
    else cur.requests.push(line.replace(/^[-*]\s+/, ''));
  }
  return out;
}

/** A failing scene its owner listed as `blocked:` becomes BLOCKED (reported, not fatal). */
export function applyRequests(results, requests) {
  for (const r of results) {
    if (r.status === 'fail' && requests.get(r.owner)?.blocked.has(r.name)) r.status = 'blocked';
  }
  return results;
}

// ---------- baseline ----------

export function baselineOf(results, chrome) {
  const scenes = {};
  for (const r of results) {
    scenes[r.name] = { status: r.status, diffPixels: r.diffPixels, failCount: r.failCount };
    if (r.diffCells !== undefined) scenes[r.name].diffCells = r.diffCells;
  }
  return { version: 1, chrome, written: new Date().toISOString(), scenes };
}

/** More than the baseline by over 1 % (and 10, so a near-zero baseline does not flag noise). */
const grew = (now, was) => now > was * 1.01 + 10;

/**
 * Scenes that got worse than the baseline: a pass that no longer passes, or more differing pixels (a motion scene:
 * more differing cells over all its frames; not compared against a baseline that has no cell total). The failure
 * count is not compared: once a shared frame is fixed, the content inside it splits into more, smaller clusters
 * while fewer pixels differ. A scene its owner listed as blocked is reported as blocked, not as a regression.
 */
export function regressions(results, baseline) {
  const out = [];
  for (const r of results) {
    const b = baseline.scenes?.[r.name];
    if (!b || r.status === 'blocked') continue;
    if (b.status === 'pass' && r.status !== 'pass') out.push(`${r.name}: passed in the baseline, now ${r.status}`);
    else if (grew(r.diffPixels, b.diffPixels)) out.push(`${r.name}: ${r.diffPixels} differing px, baseline ${b.diffPixels}`);
    else if (r.diffCells !== undefined && b.diffCells !== undefined && grew(r.diffCells, b.diffCells)) {
      out.push(`${r.name}: ${r.diffCells} differing cells, baseline ${b.diffCells}`);
    }
  }
  return out;
}

export function exitCode({ results, regressions: regs = [], inventoryProblems = [], reportOnly = false }) {
  if (regs.length || inventoryProblems.length) return 1;
  if (!reportOnly && results.some((r) => r.status === 'fail')) return 1;
  return 0;
}

// ---------- inventory ----------

const CITATION = /(?<![\w/\\.:-])((?:[A-Za-z]:)?[\w.\-/\\]*[\w-]\.[A-Za-z][A-Za-z0-9]*):(\d+)(?:-(\d+))?(?![\d])/g;

/** Problems of the audit inventory: missing sections, scenes without a row, `path:line` citations out of range. */
export function checkInventory(file, manifest, root) {
  const text = fs.readFileSync(file, 'utf8');
  const lines = text.split(/\r?\n/);
  const problems = [];
  for (const s of INVENTORY_SECTIONS) if (!lines.some((l) => l.trim() === s)) problems.push(`section "${s}" missing`);
  const start = lines.findIndex((l) => l.trim() === '## Per-screen rows');
  if (start < 0) {
    problems.push('section "## Per-screen rows" missing');
  } else {
    let end = lines.findIndex((l, i) => i > start && /^##\s/.test(l));
    if (end < 0) end = lines.length;
    const cells = new Set();
    for (const l of lines.slice(start + 1, end)) {
      if (!l.trim().startsWith('|')) continue;
      for (const c of l.split('|')) cells.add(c.trim().replace(/^`|`$/g, ''));
    }
    for (const s of manifest.scenes) if (!cells.has(s.name)) problems.push(`scene ${s.name} has no row under "## Per-screen rows"`);
  }
  const lineCounts = new Map();
  lines.forEach((l, i) => {
    for (const m of l.matchAll(CITATION)) {
      if (/^https?$/i.test(m[1]) || l.slice(Math.max(0, m.index - 3), m.index).includes('//')) continue;
      const file2 = path.isAbsolute(m[1]) ? m[1] : path.join(root, m[1]);
      const last = Number(m[3] ?? m[2]);
      if (!fs.existsSync(file2) || !fs.statSync(file2).isFile()) { problems.push(`line ${i + 1}: ${m[0]} names a missing file`); continue; }
      if (!lineCounts.has(file2)) lineCounts.set(file2, fs.readFileSync(file2, 'utf8').split(/\r?\n/).length);
      if (Number(m[2]) < 1 || last > lineCounts.get(file2)) problems.push(`line ${i + 1}: ${m[0]} is past the end of the file (${lineCounts.get(file2)} lines)`);
    }
  });
  return problems;
}

// ---------- scenes ----------

function writePng(file, img) {
  fs.writeFileSync(file, encodePng(img));
}

function readApp(appDir, names, what) {
  for (const n of names) {
    const f = path.join(appDir, n);
    if (fs.existsSync(f)) {
      const img = decodePng(fs.readFileSync(f));
      if (img.width !== WIDTH || img.height !== HEIGHT) throw new Error(`${what}: ${f} is ${img.width}x${img.height}, expected ${WIDTH}x${HEIGHT}`);
      return img;
    }
  }
  throw new Error(`${what}: app capture missing (looked for ${names.join(', ')} in ${appDir})`);
}

function unreasoned(scene) {
  const out = [];
  (scene.masks || []).forEach((m, i) => { if (!String(m.reason ?? '').trim()) out.push(`mask ${i + 1} has no reason`); });
  (scene.overrides || []).forEach((m, i) => { if (!String(m.reason ?? '').trim()) out.push(`override ${i + 1} has no reason`); });
  (scene.aa || []).forEach((m, i) => { if (!String(m.reason ?? '').trim()) out.push(`aa ${i + 1} has no reason`); });
  return out;
}

/**
 * Mockup ms of the 0 % frames the app grabs just before their leg fires: the legs `zeroBeforeFire` names (`true` =
 * every leg). A grab at the fire collides with the transition's first frame (PrintWindow is served on the app's UI
 * thread, which is busy building that frame) and returns a frame 64-73 ms after the fire; a leg whose state before the
 * fire is its 0 % state is grabbed while the app is idle instead. A leg whose trigger swaps the content in its first
 * frame must not be named: its pre-fire state is the old content.
 */
export function zeroBeforeFireMs(scene) {
  if (!scene.zeroBeforeFire) return [];
  return motionFrames(scene)
    .filter((l) => scene.zeroBeforeFire === true || scene.zeroBeforeFire.includes(l.leg))
    .flatMap((l) => l.frames.filter((f) => f.pct === 0).map((f) => f.ms));
}

/** capture-harness.ps1 arguments for one scene: its page in the dark theme, the client area, the scene's pointer, and
 * for a motion scene every frame's mockup ms with the app slowed as much as the mockup (and the 0 % frames to grab
 * before their leg fires), each frame rendered by the app itself at its time: a PrintWindow grab is served on the app's
 * UI thread behind the frame it is drawing and returned a frame up to tens of ms late, the app's own render of a
 * settled page is pixel for pixel the grab's. */
export function captureArgs(scene, { dataRoot, out }) {
  const args = ['-Pages', scene.page, '-Themes', 'dark', '-ClientOnly', '-DataRoot', dataRoot, '-Out', out];
  if (scene.pointer) args.push('-Pointer', [scene.pointer.x, scene.pointer.y, ...(scene.pointer.down ? ['down'] : [])].join(','));
  if (scene.kind === 'motion') {
    const ms = [...new Set(motionFrames(scene).flatMap((l) => l.frames.map((f) => f.ms)))];
    args.push('-Frames', ms.join(','), '-MotionScale', String(SLOW), '-FrameSource', 'snapshot');
    const early = zeroBeforeFireMs(scene);
    if (early.length) args.push('-BeforeFire', early.join(','));
  }
  return args;
}

/**
 * How long a capture has worked: the wall time since `start` less every span from a "capture lock: waiting" line of the
 * harness to its next "capture lock: held" line (the wait for another run's capture). `line(text, now)` takes each
 * output line as it arrives, `used(now)` gives the time worked so far.
 */
export function captureClock(start) {
  let waitingSince = null, waited = 0;
  return {
    line(text, now) {
      if (waitingSince === null && /^capture lock: waiting/.test(text)) waitingSince = now;
      else if (waitingSince !== null && /^capture lock: held/.test(text)) { waited += now - waitingSince; waitingSince = null; }
    },
    used(now) { return now - start - waited - (waitingSince === null ? 0 : now - waitingSince); },
  };
}

/** Runs the capture harness; stopped once it has worked `CAPTURE_TIMEOUT_MS` (`captureClock`). Rejects as `execFile`
 * does (`code`, `killed`, `stdout`, `stderr`) on a non-zero exit or the timeout. */
function runCapture(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn('powershell.exe', args, { windowsHide: true });
    const clock = captureClock(Date.now());
    let stdout = '', stderr = '', partial = '', killed = false;
    proc.stdout.setEncoding('utf8');
    proc.stderr.setEncoding('utf8');
    proc.stdout.on('data', (d) => {
      stdout += d;
      const lines = (partial + d).split(/\r?\n/);
      partial = lines.pop();
      for (const l of lines) clock.line(l.trim(), Date.now());
    });
    proc.stderr.on('data', (d) => { stderr += d; });
    const watch = setInterval(() => {
      if (clock.used(Date.now()) <= CAPTURE_TIMEOUT_MS) return;
      killed = true;
      proc.kill();
    }, 1000);
    proc.on('error', (e) => { clearInterval(watch); reject(Object.assign(e, { stdout, stderr, killed })); });
    proc.on('close', (code) => {
      clearInterval(watch);
      if (code === 0 && !killed) resolve({ stdout, stderr });
      else reject(Object.assign(new Error(`capture harness exit ${code}`), { code, killed, stdout, stderr }));
    });
  });
}

/** Captures one scene from the app into `appDir` as `<scene>.png` or `<scene>-f<ms>.png`, from a fresh data root. */
async function captureApp(scene, appDir) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'altor-visual-gate-app-'));
  try {
    const out = path.join(tmp, 'png');
    const args = ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', CAPTURE_SCRIPT, ...captureArgs(scene, { dataRoot: path.join(tmp, 'data'), out })];
    let output;
    try {
      ({ stdout: output } = await runCapture(args));
    } catch (e) {
      const said = `${e.stdout ?? ''}${e.stderr ?? ''}`.trim().split(/\r?\n/).slice(-6).join(' | ');
      throw new Error(`app capture of ${scene.name} failed (${e.killed ? 'timed out' : `exit ${e.code}`})${said ? `: ${said}` : ''}`);
    }
    fs.mkdirSync(appDir, { recursive: true });
    // The harness's own lines (window, and for a motion page each frame's lateness) kept beside the captures.
    fs.writeFileSync(path.join(appDir, `${scene.name}.capture.txt`), output);
    // An app window that is not the foreground one has no keyboard focus: its focus rings and focused fields are not
    // drawn, while the board's page always has focus.
    if (/ inactive( |$)/m.test(output)) console.warn(`visual-gate: warning: ${scene.name}: the app window was not the foreground window when captured; focus rings and focused fields can differ from the board`);
    const stem = `${scene.page}-dark`;
    for (const f of fs.readdirSync(out)) {
      if (f === `${stem}.png`) fs.copyFileSync(path.join(out, f), path.join(appDir, `${scene.name}.png`));
      else if (f.startsWith(`${stem}-f`) && f.endsWith('.png')) fs.copyFileSync(path.join(out, f), path.join(appDir, `${scene.name}${f.slice(stem.length)}`));
    }
  } finally {
    // The stopped app can hold a file of its data root a little longer (EPERM): a leftover temp folder is a warning.
    try {
      fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (e) {
      console.warn(`visual-gate: warning: could not remove ${tmp}: ${e.code ?? e.message}`);
    }
  }
}

/**
 * The board twice: `gpu`, as Chrome draws it by default (the reference of everything but icons), and `cpu`, rasterized
 * on the CPU (the reference of icon boxes); see `defaults.reason` in the manifest. `close()` in a `finally`.
 */
export async function launchBoards({ chromePath } = {}) {
  const gpu = await launchChrome({ chromePath });
  let cpu;
  try {
    cpu = await launchChrome({ chromePath, cpuRaster: true });
  } catch (e) {
    await gpu.close();
    throw e;
  }
  return { gpu, cpu, version: gpu.version, async close() { await Promise.all([gpu.close(), cpu.close()]); } };
}

/** Captures and compares one scene; writes its images under `outDir/<scene>/`. */
async function runScene(boards, mockup, scene, defaults, o, outDir) {
  if (o.captureApp) await captureApp(scene, o.appDir);
  const dir = path.join(outDir, scene.name);
  fs.mkdirSync(dir, { recursive: true });
  const res = { name: scene.name, kind: scene.kind, owner: scene.owner, dir, warnings: unreasoned(scene) };
  const opts = { ...defaults, masks: scene.masks, aa: scene.aa };
  if (scene.kind === 'motion') {
    const cap = await captureMotion(boards.gpu, mockup, scene);
    const icons = await captureMotion(boards.cpu, mockup, scene);
    res.frames = [];
    for (const [i, f] of cap.frames.entries()) {
      const app = readApp(o.appDir, [`${scene.name}-f${f.ms}.png`, `${scene.page}-dark-f${f.ms}.png`], `${scene.name} ${f.leg} ${f.pct}%`);
      const iconMock = icons.frames[i].image;
      const c = compareCells(f.image, app, { ...opts, region: cap.region, textBoxes: f.textBoxes, iconMock });
      const stem = `${f.leg}-${f.pct}`;
      writePng(path.join(dir, `${stem}-mockup.png`), f.image);
      writePng(path.join(dir, `${stem}-mockup-icons.png`), iconMock);
      writePng(path.join(dir, `${stem}-app.png`), app);
      writePng(path.join(dir, `${stem}-side.png`), sideBySide(f.image, app));
      writePng(path.join(dir, `${stem}-diff.png`), c.image);
      res.frames.push({ leg: f.leg, pct: f.pct, ms: f.ms, pass: c.pass, reasons: c.reasons, cellPct: c.cellPct, cellsDiffer: c.cellsDiffer, cells: c.cells, textFails: c.textFails, seek: f.seek });
    }
    const bad = res.frames.filter((f) => !f.pass);
    res.reasons = bad.map((f) => `${f.leg} ${f.pct}%: ${f.reasons.join('; ')}`);
    res.failCount = bad.length;
    res.diffPixels = 0;
    res.diffCells = res.frames.reduce((n, f) => n + f.cellsDiffer, 0);
  } else {
    const cap = await captureStatic(boards.gpu, mockup, scene);
    const icons = await captureStatic(boards.cpu, mockup, scene);
    const app = readApp(o.appDir, [`${scene.name}.png`, `${scene.page}-dark.png`], scene.name);
    const c = compareStatic(cap.image, app, { ...opts, region: cap.region, textBoxes: cap.textBoxes, iconMock: icons.image });
    writePng(path.join(dir, 'mockup.png'), cap.image);
    writePng(path.join(dir, 'mockup-icons.png'), icons.image);
    writePng(path.join(dir, 'app.png'), app);
    writePng(path.join(dir, 'side.png'), sideBySide(cap.image, app));
    writePng(path.join(dir, 'diff.png'), c.image);
    fs.writeFileSync(path.join(dir, 'text-boxes.json'), JSON.stringify(cap.textBoxes, null, 1));
    Object.assign(res, {
      reasons: c.reasons, diffPixels: c.diffPixels, totalPct: c.totalPct, maxCluster: c.maxCluster,
      clusters: c.clusters, textFails: c.textFails, failCount: c.failCount,
    });
  }
  if (o.strict && res.warnings.length) {
    res.reasons.push(...res.warnings);
    res.failCount += res.warnings.length;
  }
  res.status = res.reasons.length ? 'fail' : 'pass';
  return res;
}

// ---------- report ----------

function reportMd(meta, results, regs, inventoryProblems) {
  const out = [`# Visual gate report`, '', `- When: ${meta.when}`, `- Chrome: ${meta.chrome ?? 'not started'}`, `- Mockup: ${meta.mockup ?? '—'}`,
    `- App captures: ${meta.appDir ?? '—'}`, `- Exit: ${meta.exit}`, ''];
  if (results.length) {
    out.push('| Scene | Kind | Owner | Status | Why |', '|---|---|---|---|---|');
    for (const r of results) out.push(`| ${r.name} | ${r.kind} | ${r.owner} | ${r.status.toUpperCase()} | ${(r.reasons || []).join('; ').replace(/\|/g, '/') || '—'} |`);
    out.push('');
  }
  for (const r of results.filter((x) => x.status !== 'pass')) {
    out.push(`## ${r.name} (${r.status})`, '', `Images: ${r.dir}`, '');
    for (const c of r.clusters || []) out.push(`- pixel cluster ${c.count}px at x${c.box[0]}-${c.box[2]} y${c.box[1]}-${c.box[3]}`);
    for (const t of r.textFails || []) out.push(`- text "${t.text}" box ${t.box.join(',')}: ${t.reason} (mockup ink ${t.mockInk ?? '—'} ${t.mockColour ?? ''}, app ink ${t.appInk ?? '—'} ${t.appColour ?? ''})`);
    for (const f of (r.frames || []).filter((x) => !x.pass)) {
      out.push(`- frame ${f.leg} ${f.pct}% (${f.ms} ms): ${f.reasons.join('; ')}`);
      for (const c of f.cells.slice(0, 5)) out.push(`  - cell x${c.box[0]} y${c.box[1]} off by ${c.delta}`);
    }
    out.push('');
  }
  const warned = results.filter((r) => r.warnings?.length);
  if (warned.length) { out.push('## Masks / overrides / aa entries without a reason', ''); for (const r of warned) out.push(`- ${r.name}: ${r.warnings.join('; ')}`); out.push(''); }
  if (regs.length) { out.push('## Baseline regressions', '', ...regs.map((x) => `- ${x}`), ''); }
  if (inventoryProblems.length) { out.push('## Inventory problems', '', ...inventoryProblems.map((x) => `- ${x}`), ''); }
  return out.join('\n');
}

function writeReport(outDir, meta, results, regs, inventoryProblems) {
  fs.mkdirSync(outDir, { recursive: true });
  const json = { ...meta, results, regressions: regs, inventoryProblems };
  fs.writeFileSync(path.join(outDir, 'report.json'), JSON.stringify(json, null, 1));
  fs.writeFileSync(path.join(outDir, 'report.md'), reportMd(meta, results, regs, inventoryProblems));
}

function defaultOut() {
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*/, '').replace('T', '-');
  return path.join(os.tmpdir(), 'altor-visual-gate', stamp);
}

// ---------- self-test ----------

const injectCss = (css) => `(() => { const s = document.createElement('style'); s.textContent = ${JSON.stringify(css)}; document.head.appendChild(s); return true; })()`;

/** The first 20x20 block (scanning the content card) clear of every inflated text box, shifted by 8 levels. */
export function shiftBlock(img, textBoxes, size = 20, levels = 8) {
  const pad = TEXT_INFLATE + 2;
  const clear = (x, y) => textBoxes.every((t) => x + size <= t.x - pad || x >= t.x + t.w + pad || y + size <= t.y - pad || y >= t.y + t.h + pad);
  for (let y = 300; y + size <= img.height - 20; y += 10) {
    for (let x = 400; x + size <= img.width - 20; x += 10) {
      if (!clear(x, y)) continue;
      const out = cloneImage(img);
      for (let yy = y; yy < y + size; yy++) for (let xx = x; xx < x + size; xx++) {
        const i = (yy * img.width + xx) * 4;
        for (let k = 0; k < 3; k++) out.data[i + k] = out.data[i + k] + levels <= 255 ? out.data[i + k] + levels : out.data[i + k] - levels;
      }
      return { image: out, at: [x, y, size, size] };
    }
  }
  throw new Error('self-test: no 20x20 block clear of text');
}

/** The glyph pixels of the first text box in the content card (wider than 40 px), or of box `t`, moved by 8 levels: a
 * text (or icon) colour change. */
export function tintText(img, textBoxes, levels = 8, t = textBoxes.find((b) => !b.kind && b.x >= 400 && b.y >= 150 && b.w > 40)) {
  if (!t) throw new Error('self-test: no text box in the content card');
  const out = cloneImage(img);
  const at = (x, y) => (y * img.width + x) * 4;
  const l = (i) => 0.2126 * img.data[i] + 0.7152 * img.data[i + 1] + 0.0722 * img.data[i + 2];
  const bg = l(at(t.x - TEXT_INFLATE, t.y - TEXT_INFLATE));
  for (let y = t.y; y < t.y + t.h; y++) for (let x = t.x; x < t.x + t.w; x++) {
    const i = at(x, y);
    if (Math.abs(l(i) - bg) <= INK_CONTRAST) continue;
    for (let k = 0; k < 3; k++) out.data[i + k] = out.data[i + k] + levels <= 255 ? out.data[i + k] + levels : out.data[i + k] - levels;
  }
  return { image: out, text: t.text };
}

/** `img` with `cpu`'s pixels inside every icon box (widened by `TEXT_INFLATE`): the board with its icons rasterized on
 * the CPU, as the app rasterizes them. */
export function withCpuIcons(img, cpu, textBoxes) {
  const out = cloneImage(img);
  for (const b of textBoxes) {
    if (b.kind !== 'icon') continue;
    const x0 = Math.max(0, b.x - TEXT_INFLATE), x1 = Math.min(img.width, b.x + b.w + TEXT_INFLATE);
    for (let y = Math.max(0, b.y - TEXT_INFLATE); y < Math.min(img.height, b.y + b.h + TEXT_INFLATE); y++) {
      out.data.set(cpu.data.subarray((y * img.width + x0) * 4, (y * img.width + x1) * 4), (y * img.width + x0) * 4);
    }
  }
  return out;
}

/** Draws the icon whose box starts at `x`, `y` with another icon's paths: a wrong glyph. */
const wrongGlyphJs = (x, y) => `(() => {
  const all = [...document.querySelectorAll('svg.i')];
  const t = all.find((e) => { const b = e.getBoundingClientRect(); return Math.floor(b.left) === ${x} && Math.floor(b.top) === ${y}; });
  const s = t && all.find((e) => e.innerHTML !== t.innerHTML && e.getAttribute('viewBox') === t.getAttribute('viewBox'));
  if (!s) throw new Error('self-test: no icon at ${x},${y} or no other icon on the page');
  t.innerHTML = s.innerHTML;
  return true;
})()`;

async function selfTest(o, manifest) {
  const outDir = path.resolve(o.out ?? defaultOut());
  const mockup = requireFile(path.resolve(mainCheckout(), o.mockup ?? manifest.mockup), 'mockup');
  const scene = { name: 'self-test', kind: 'static', owner: 'self-test', route: 'hosts', page: 'hosts-list' };
  const boards = await launchBoards({ chromePath: o.chrome });
  const browser = boards.gpu;
  const results = [];
  try {
    const base = await captureStatic(browser, mockup, scene);
    const again = await captureStatic(browser, mockup, scene);
    const margin = await captureStatic(browser, mockup, scene, injectCss('.card-main{margin-right:9px}'));
    const border = await captureStatic(browser, mockup, scene, injectCss('.nav{border:1px solid transparent}'));
    const icons = await captureStatic(browser, mockup, scene, injectCss('svg.i{position:relative;left:2px}'));
    const block = shiftBlock(again.image, base.textBoxes);
    const tint = tintText(again.image, base.textBoxes);
    // A card with its own bright label over the right half of a content line: the line keeps a box on its uncovered
    // half, and an 8-level tint of that half's glyphs must fail on the line, not be outweighed by the card's label.
    const line = base.textBoxes.find((b) => !b.kind && b.x >= 400 && b.y >= 150 && b.w > 100);
    if (!line) throw new Error('self-test: no text line wider than 100 px in the content card');
    const half = await captureStatic(browser, mockup, scene, `(() => { const d = document.createElement('div');
      d.style.cssText = 'position:fixed;z-index:99;left:${line.x + Math.round(line.w / 2)}px;top:${line.y - 6}px;width:240px;height:${line.h + 12}px;background:#2b3038;color:#fff;font:600 14px sans-serif;padding:6px 4px;box-sizing:border-box;white-space:nowrap';
      d.textContent = 'Include'; document.body.appendChild(d); return true; })()`);
    const halfLine = half.textBoxes.filter((b) => b.text === line.text && b.x === line.x && b.y === line.y);
    if (halfLine.length !== 1 || halfLine[0].w >= line.w) throw new Error(`self-test: the half-covered line "${line.text}" was not cut to its uncovered part`);
    const halfTint = tintText(half.image, halfLine);
    // Icons judged against the board rasterized on the CPU: the app's icons are that board's, so a real change of an
    // icon (2 px over, 8 levels, another glyph) must still fail on that icon.
    const pair = async (js) => {
      const [gpu, cpu] = [await captureStatic(browser, mockup, scene, js), await captureStatic(boards.cpu, mockup, scene, js)];
      return withCpuIcons(gpu.image, cpu.image, gpu.textBoxes);
    };
    const baseCpu = await captureStatic(boards.cpu, mockup, scene);
    const asApp = await pair();
    // The search field's icon, and the first host row's: another glyph in the search field's box (the terminal's) keeps
    // its ink box, centre and stroke colour, which is all an icon is judged by, so the row's icon is swapped instead.
    const firstIcon = base.textBoxes.find((b) => b.kind === 'icon' && b.x >= 400 && b.y >= 150);
    const rowIcon = base.textBoxes.find((b) => b.kind === 'icon' && b.x >= 400 && b.y >= 180);
    if (!firstIcon || !rowIcon) throw new Error('self-test: no icon in the content card');
    const on = (t) => (f) => f.kind === 'icon' && f.box[0] === t.x - TEXT_INFLATE && f.box[1] === t.y - TEXT_INFLATE;
    const onIcon = on(firstIcon);
    // name, app image, expected verdict, for a failure the text / icon failure that must be among the reasons, the
    // board capture compared against (default: base) and its CPU raster, the icons' reference (default: none).
    const cases = [
      ['identical', again.image, true],
      ['card-margin-1px', margin.image, false],
      ['nav-border-1px', border.image, false],
      [`block-8-levels@${block.at.join(',')}`, block.image, false],
      ['icons-2px', icons.image, false, (f) => f.kind === 'icon' && /ink box/.test(f.reason)],
      [`text-colour-8-levels "${tint.text}"`, tint.image, false, (f) => f.kind === 'text' && /ink colour/.test(f.reason)],
      [`half-under-card-8-levels "${line.text}"`, halfTint.image, false, (f) => f.kind === 'text' && f.text === line.text.slice(0, 80) && /ink colour/.test(f.reason), half],
      ['cpu-icons-identical', asApp, true, null, base, baseCpu],
      ['cpu-icons-2px', await pair(injectCss('svg.i{position:relative;left:2px}')), false, (f) => onIcon(f) && /ink box/.test(f.reason), base, baseCpu],
      ['cpu-icon-colour-8-levels', tintText(asApp, [], 8, firstIcon).image, false, (f) => onIcon(f) && /ink colour/.test(f.reason), base, baseCpu],
      ['cpu-icon-wrong-glyph', await pair(wrongGlyphJs(rowIcon.x, rowIcon.y)), false, on(rowIcon), base, baseCpu],
    ];
    for (const [name, img, expectPass, why, board = base, icons = null] of cases) {
      const c = compareStatic(board.image, img, { ...manifest.defaults, textBoxes: board.textBoxes, iconMock: icons?.image });
      const dir = path.join(outDir, 'self-test', name.replace(/[^\w.-]/g, '_'));
      fs.mkdirSync(dir, { recursive: true });
      writePng(path.join(dir, 'diff.png'), c.image);
      writePng(path.join(dir, 'side.png'), sideBySide(board.image, img));
      const ok = c.pass === expectPass && (!why || c.textFails.some(why));
      results.push({ name, kind: 'static', owner: 'self-test', dir, status: ok ? 'pass' : 'fail', diffPixels: c.diffPixels, failCount: c.failCount, clusters: c.clusters, textFails: c.textFails,
        reasons: ok ? [] : [`expected ${expectPass ? 'pass' : 'fail'}${why ? ' on its ink' : ''}, got ${c.pass ? 'pass' : 'fail'}${c.reasons.length ? ` (${c.reasons.join('; ')})` : ''}`] });
      console.log(`${ok ? 'ok  ' : 'BAD '} ${name}: ${c.pass ? 'pass' : `fail (${c.reasons.join('; ')})`}, expected ${expectPass ? 'pass' : 'fail'}${why ? ' on its ink' : ''}`);
    }
    const textOk = base.textBoxes.length > 0;
    results.push({ name: 'text-boxes-found', kind: 'static', owner: 'self-test', dir: outDir, status: textOk ? 'pass' : 'fail', diffPixels: 0, failCount: textOk ? 0 : 1, reasons: textOk ? [] : ['no text boxes collected'] });
    console.log(`${textOk ? 'ok  ' : 'BAD '} text boxes collected: ${base.textBoxes.length}`);
    const exit = results.every((r) => r.status === 'pass') ? 0 : 1;
    writeReport(outDir, { when: new Date().toISOString(), chrome: browser.version, mockup, appDir: null, exit, mode: 'self-test' }, results, [], []);
    console.log(`self-test ${exit ? 'FAILED' : 'passed'} · ${browser.version} · report ${path.join(outDir, 'report.md')}`);
    return exit;
  } finally {
    await boards.close();
  }
}

// ---------- main ----------

async function run(o) {
  const manifest = loadManifest();
  if (o.selfTest) return selfTest(o, manifest);
  const outDir = path.resolve(o.out ?? defaultOut());
  const main = mainCheckout();
  const inventoryProblems = o.inventory
    ? checkInventory(requireFile(path.resolve(main, o.inventory), 'inventory'), manifest, workRoot())
    : [];
  const requests = o.requests ? parseRequests(fs.readFileSync(requireFile(path.resolve(main, o.requests), 'requests file'), 'utf8')) : new Map();
  const baseline = o.baseline ? JSON.parse(fs.readFileSync(requireFile(path.resolve(o.baseline), 'baseline'), 'utf8')) : null;
  const sceneRun = !o.inventory || o.scenes || o.owner || o.kind || o.allKinds;
  const scenes = sceneRun ? selectScenes(manifest, o) : [];
  const meta = { when: new Date().toISOString(), chrome: null, mockup: null, appDir: path.resolve(o.appDir ?? path.join(outDir, 'app')) };
  const results = [];
  if (scenes.length) {
    meta.mockup = requireFile(path.resolve(main, o.mockup ?? manifest.mockup), 'mockup');
    if (o.appDir) requireFile(meta.appDir, 'app capture directory');
    const boards = await launchBoards({ chromePath: o.chrome });
    meta.chrome = boards.version;
    try {
      for (const s of scenes) {
        const r = await runScene(boards, meta.mockup, s, manifest.defaults, { ...o, appDir: meta.appDir, captureApp: !o.appDir }, outDir);
        applyRequests([r], requests);
        results.push(r);
        console.log(`${r.status.toUpperCase().padEnd(5)} ${s.name}${r.reasons.length ? ` — ${r.reasons.join('; ')}` : ''}`);
      }
    } finally {
      await boards.close();
    }
  }
  const regs = baseline ? regressions(results, baseline) : [];
  if (o.writeBaseline) {
    fs.mkdirSync(path.dirname(path.resolve(o.writeBaseline)), { recursive: true });
    fs.writeFileSync(path.resolve(o.writeBaseline), JSON.stringify(baselineOf(results, meta.chrome), null, 1) + '\n');
  }
  meta.exit = exitCode({ results, regressions: regs, inventoryProblems, reportOnly: o.reportOnly });
  writeReport(outDir, meta, results, regs, inventoryProblems);
  for (const x of regs) console.log(`REGRESSION ${x}`);
  for (const x of inventoryProblems) console.log(`INVENTORY ${x}`);
  const count = (s) => results.filter((r) => r.status === s).length;
  console.log(`visual-gate: ${count('pass')} pass, ${count('fail')} fail, ${count('blocked')} blocked · report ${path.join(outDir, 'report.md')}`);
  return meta.exit;
}

async function main() {
  let o;
  try {
    o = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`visual-gate: ${e.message}`);
    return 2;
  }
  try {
    return await run(o);
  } catch (e) {
    console.error(`visual-gate: tool failure: ${e.message}`);
    return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = await main();
