#!/usr/bin/env node
/**
 * Dependency-free typography check for public CI.
 *   node scripts/check-typography.mjs [--ascii] [--baseline=file.json [--update-baseline]] <path>...
 * A baseline file records the accepted count per file and finding type. The check then fails only
 * when a count goes up, so old text can be cleaned over time while new text stays clean.
 * Always flags: the long dash (U+2014) and hidden characters (zero-width, BOM, no-break space).
 * With --ascii also flags: the short dash (U+2013), curly quotes, the ellipsis character and arrows.
 * Scans .md files, and .go, .ts, .tsx, .html when given a path that contains them.
 */
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { extname, join } from 'node:path';

const EXT = new Set(['.md', '.go', '.ts', '.tsx', '.html']);
const SKIP = new Set(['node_modules', '.git', 'tmp', 'site', 'dist', 'vendor']);
const ascii = process.argv.includes('--ascii');
const paths = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const baselineArg = process.argv.find((a) => a.startsWith('--baseline='));
const baselinePath = baselineArg ? baselineArg.slice('--baseline='.length) : null;
const update = process.argv.includes('--update-baseline');

const rules = [
  [/—/g, 'long dash (U+2014)'],
  [/[​-‏⁠﻿ ]/g, 'hidden character'],
];
if (ascii) {
  rules.push(
    [/–/g, 'short dash (U+2013)'],
    [/[‘’“”]/g, 'curly quote'],
    [/…/g, 'ellipsis character'],
    [/[←-⇿]/g, 'arrow'],
  );
}

function* walk(p) {
  const st = statSync(p);
  if (st.isFile()) { if (EXT.has(extname(p))) yield p; return; }
  for (const name of readdirSync(p)) {
    if (SKIP.has(name)) continue;
    yield* walk(join(p, name));
  }
}

const counts = {};
const where = {};
for (const root of paths) {
  for (const file of walk(root)) {
    const lines = readFileSync(file, 'utf8').split('\n');
    lines.forEach((line, i) => {
      for (const [re, label] of rules) {
        re.lastIndex = 0;
        if (re.test(line)) {
          const key = `${file}|${label}`;
          counts[key] = (counts[key] || 0) + 1;
          (where[key] ||= []).push(i + 1);
        }
      }
    });
  }
}

if (update && baselinePath) {
  writeFileSync(baselinePath, `${JSON.stringify(counts, null, 2)}\n`);
  console.log(`baseline written: ${Object.keys(counts).length} entries`);
  process.exit(0);
}

const base = baselinePath && existsSync(baselinePath) ? JSON.parse(readFileSync(baselinePath, 'utf8')) : {};
let bad = 0;
for (const [key, n] of Object.entries(counts)) {
  const allowed = base[key] || 0;
  if (n > allowed) {
    const [file, label] = key.split('|');
    console.log(`${file}: ${label}: ${n} found, ${allowed} allowed (lines ${where[key].join(', ')})`);
    bad += n - allowed;
  }
}
console.log(bad ? `FAIL: ${bad} new typography finding(s)` : 'OK: typography');
process.exit(bad ? 1 : 0);
