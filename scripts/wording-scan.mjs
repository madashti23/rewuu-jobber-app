#!/usr/bin/env node
// Wording scan for public copy: blocks banned product terms and any mention of
// backlinks, link-building or search-optimisation language in public files.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const files = ['README.md', 'MARKETPLACE_LISTING.md', 'CHANGELOG.md', 'src/worker.js', 'wrangler.toml', 'package.json'];

const banned = [
  /\binterviews?\b/i,
  /\bAI survey generator\b/i,
  /\bCSAT\b/,
  /\bNPS\b/,
  /\bratings?\b/i,
  /\bfeedback analytics\b/i,
  /\bbacklinks?\b/i,
  /\bdofollow\b/i,
  /\bnofollow\b/i,
  /\bSEO\b/,
  /\blink building\b/i,
  /\brankings?\b/i,
  /\btraffic\b/i,
  /\bcompetitor/i,
  /\bsurvey\b/i,
];

let failed = false;
for (const rel of files) {
  const full = path.join(root, rel);
  if (!fs.existsSync(full)) continue;
  const text = fs.readFileSync(full, 'utf8');
  for (const re of banned) {
    const m = text.match(re);
    if (m) {
      console.error(`FAIL ${rel}: matched banned term ${JSON.stringify(m[0])} (${re})`);
      failed = true;
    }
  }
}
if (failed) process.exit(1);
console.log(`wording scan passed (${files.length} files)`);
