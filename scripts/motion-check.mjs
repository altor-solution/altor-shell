#!/usr/bin/env node
// Static motion check: every Slint `animate` in ui/*.slint takes its duration from a `Theme.d-*` token, and every row
// of scripts/visual-gate/motion-spec.json is present in the code with its token, easing and delay (Slint rows) or
// its value (Rust timer constants).
//
//   node scripts/motion-check.mjs [--owner <plan-dir>] [--upto <n>] [--rules-only] [--spec FILE] [--root DIR]
//
// Exit 0 pass · 1 a violation · 2 tool failure (spec missing or unreadable, bad arguments).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

/** Replaces `//` and block comments with spaces, keeping offsets and line numbers. */
function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, (m) => m.replace(/[^\n]/g, ' '));
}

const lineAt = (src, idx) => src.slice(0, idx).split('\n').length;

/** Every `animate a, b { k: v; … }` of a Slint source: `{line, component, props, duration, easing, delay}`. */
export function parseSlintAnimates(src) {
  const code = stripComments(src);
  const comps = [...code.matchAll(/\bcomponent\s+([A-Za-z_][\w-]*)/g)].map((m) => ({ at: m.index, name: m[1] }));
  const out = [];
  for (const m of code.matchAll(/\banimate\s+([\w\-.,\s]+?)\s*\{([^{}]*)\}/g)) {
    const props = m[1].split(',').map((p) => p.trim()).filter(Boolean);
    const body = {};
    for (const part of m[2].split(';')) {
      const kv = part.match(/^\s*([\w-]+)\s*:\s*([\s\S]+?)\s*$/);
      if (kv) body[kv[1]] = kv[2].replace(/\s+/g, ' ');
    }
    let component = null;
    for (const c of comps) if (c.at < m.index) component = c.name;
    out.push({ line: lineAt(code, m.index), component, props, duration: body.duration ?? null, easing: body.easing ?? null, delay: body.delay ?? null });
  }
  return out;
}

/** The value branches of a duration expression: `c ? a : b` → [a, b] (conditions dropped). */
function valueBranches(expr) {
  const parts = expr.split(/(\?|:)/);
  const values = [];
  for (let i = 0; i < parts.length; i += 2) {
    if (parts[i + 1] === '?') continue;
    values.push(parts[i].trim());
  }
  return values;
}

const ZERO = /^0(\.0+)?m?s$/;
const LITERAL = /^\d+(\.\d+)?m?s$/;

/** Rule violations of one animate block, independent of the spec. */
export function ruleViolations(a) {
  if (!a.duration) return ['no duration'];
  const out = [];
  for (const v of valueBranches(a.duration)) {
    if (ZERO.test(v)) continue;
    if (LITERAL.test(v)) out.push(`literal duration ${v}`);
    else if (!/\bTheme\.d-[\w-]+/.test(v)) out.push(`duration "${v}" is not from Theme.d-*`);
  }
  return out;
}

const withTheme = (t) => (String(t).startsWith('Theme.') ? String(t) : `Theme.${t}`);
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/** Matches the token as a whole identifier, e.g. `Theme.d-menu` but not `Theme.d-menu-in`. */
const tokenRe = (t) => new RegExp(`(^|[^\\w-])${escapeRe(withTheme(t))}(?![\\w-])`);
const norm = (s) => String(s ?? '').replace(/\s+/g, '');

/** Milliseconds of a Rust duration/number expression, or null when it cannot be read. */
export function rustMillis(expr) {
  const e = expr.replace(/(\d)_(?=\d)/g, '$1').trim();
  let m;
  if ((m = e.match(/Duration::from_millis\(\s*(\d+)\s*\)/))) return Number(m[1]);
  if ((m = e.match(/Duration::from_secs\(\s*(\d+)\s*\)/))) return Number(m[1]) * 1000;
  if ((m = e.match(/Duration::from_secs_f(?:32|64)\(\s*([\d.]+)\s*\)/))) return Math.round(Number(m[1]) * 1000);
  if ((m = e.match(/Duration::from_micros\(\s*(\d+)\s*\)/))) return Number(m[1]) / 1000;
  if ((m = e.match(/^(\d+(?:\.\d+)?)(?:[uif](?:8|16|32|64|128|size))?$/))) return Number(m[1]);
  return null;
}

/** Checks one Slint spec row against the parsed blocks of its file. */
function checkSlintRow(row, blocks) {
  const cands = blocks.filter((b) => b.component === row.component && b.props.includes(row.property));
  if (!cands.length) return [`row ${row.id}: no animate of ${row.property} in component ${row.component}`];
  const tok = tokenRe(withTheme(row.token));
  const hit = cands.find((b) => b.duration && tok.test(b.duration));
  if (!hit) return [`row ${row.id}: ${row.component}.${row.property} does not use ${withTheme(row.token)} (line ${cands.map((b) => b.line).join(', ')})`];
  const out = [];
  const easing = row.easing ?? 'linear';
  if (norm(easing) === 'linear') {
    if (hit.easing && norm(hit.easing) !== 'linear') out.push(`row ${row.id}: line ${hit.line} easing ${hit.easing}, spec linear`);
  } else if (!hit.easing) {
    out.push(`row ${row.id}: line ${hit.line} has no easing, spec ${easing}`);
  } else if (norm(hit.easing) !== norm(easing)) {
    out.push(`row ${row.id}: line ${hit.line} easing ${hit.easing}, spec ${easing}`);
  }
  if (row.delay !== undefined && row.delay !== null && row.delay !== 0 && row.delay !== '0ms') {
    if (!hit.delay || !tokenRe(withTheme(row.delay)).test(hit.delay)) out.push(`row ${row.id}: line ${hit.line} delay ${hit.delay ?? 'none'}, spec ${withTheme(row.delay)}`);
  } else if (hit.delay && !ZERO.test(hit.delay.trim())) {
    out.push(`row ${row.id}: line ${hit.line} delay ${hit.delay}, spec none`);
  }
  return out;
}

/** Checks one Rust timer row: the constant exists in its file and equals the row's value (ms). */
function checkRustRow(row, src) {
  const name = row.constant.replace(/[^\w]/g, '');
  const m = stripComments(src).match(new RegExp(`\\bconst\\s+${name}\\s*:[^=;]*=\\s*([^;]+);`));
  if (!m) return [`row ${row.id}: constant ${row.constant} not found in ${row.file}`];
  const ms = rustMillis(m[1]);
  if (ms === null) return [`row ${row.id}: cannot read the value of ${row.constant} (${m[1].trim()})`];
  if (ms !== row.value) return [`row ${row.id}: ${row.constant} is ${ms} ms, spec ${row.value} ms`];
  return [];
}

/**
 * Runs the check. Returns `{violations: string[], rows: n, animates: n}`; throws on a tool failure (missing spec,
 * unreadable file named by a row).
 */
export function runMotionCheck({ root, spec, owner, upto, rulesOnly }) {
  const uiDir = path.join(root, 'ui');
  const violations = [];
  const parsed = new Map();
  let animates = 0;
  const files = fs.existsSync(uiDir) ? fs.readdirSync(uiDir).filter((f) => f.endsWith('.slint')).sort() : [];
  for (const f of files) {
    const rel = `ui/${f}`;
    const blocks = parseSlintAnimates(fs.readFileSync(path.join(uiDir, f), 'utf8'));
    parsed.set(rel, blocks);
    for (const b of blocks) {
      animates++;
      for (const v of ruleViolations(b)) violations.push(`${rel}:${b.line} ${b.component ?? '?'} animate ${b.props.join(', ')}: ${v}`);
    }
  }
  if (rulesOnly) return { violations, rows: 0, animates };

  if (!fs.existsSync(spec)) throw new Error(`motion spec missing: ${spec}`);
  let doc;
  try { doc = JSON.parse(fs.readFileSync(spec, 'utf8')); } catch (e) { throw new Error(`motion spec unreadable: ${e.message}`); }
  // The spec is a list of rows; `{rows: [...]}` is read too.
  let rows = Array.isArray(doc) ? doc : doc.rows;
  if (!Array.isArray(rows)) throw new Error('motion spec has no rows array');
  if (owner) rows = rows.filter((r) => r.owner === owner);
  if (upto !== undefined) rows = rows.filter((r) => Number(r.phase) <= upto);
  for (const row of rows) {
    const file = path.join(root, row.file);
    if (!fs.existsSync(file)) { violations.push(`row ${row.id}: file ${row.file} not found`); continue; }
    if (row.kind === 'rust') {
      violations.push(...checkRustRow(row, fs.readFileSync(file, 'utf8')));
    } else {
      const blocks = parsed.get(row.file.replace(/\\/g, '/')) ?? parseSlintAnimates(fs.readFileSync(file, 'utf8'));
      violations.push(...checkSlintRow(row, blocks));
    }
  }
  return { violations, rows: rows.length, animates };
}

function parseArgs(argv) {
  const o = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const val = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--owner') o.owner = val();
    else if (a === '--upto') { o.upto = Number(val()); if (!Number.isFinite(o.upto)) throw new Error('--upto needs a number'); }
    else if (a === '--rules-only') o.rulesOnly = true;
    else if (a === '--spec') o.spec = val();
    else if (a === '--root') o.root = val();
    else throw new Error(`unknown argument ${a}`);
  }
  return o;
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`motion-check: ${e.message}`);
    return 2;
  }
  const root = path.resolve(opts.root ?? path.join(SCRIPT_DIR, '..'));
  const spec = path.resolve(opts.spec ?? path.join(root, 'scripts', 'visual-gate', 'motion-spec.json'));
  let res;
  try {
    res = runMotionCheck({ ...opts, root, spec });
  } catch (e) {
    console.error(`motion-check: ${e.message}`);
    return 2;
  }
  for (const v of res.violations) console.log(`FAIL ${v}`);
  const scope = opts.rulesOnly ? 'rules only' : `${res.rows} spec row(s)`;
  console.log(`motion-check: ${res.animates} animate block(s), ${scope}, ${res.violations.length} violation(s)`);
  return res.violations.length ? 1 : 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exitCode = main();
