// Licence allow-list check (R-11, TD-003). Fails CI when any installed
// dependency, production or development, has a licence outside the list.
//
// Usage: node scripts/check-licences.mjs   (after pnpm install)
//
// SPDX expressions are honoured: "A OR B" passes if either is allowed,
// "A AND B" only if both are. Anything unrecognised fails, so a new
// licence is a decision for a person, not a silent pass.
import { execSync } from 'node:child_process';

const ALLOWED = new Set([
  'MIT', 'MIT-0', 'ISC', '0BSD', 'BSD-2-Clause', 'BSD-3-Clause', 'Apache-2.0',
  'BlueOak-1.0.0', 'CC0-1.0', 'Unlicense', 'PostgreSQL', 'Python-2.0',
  // Data and fonts, not code.
  'CC-BY-4.0', 'OFL-1.1',
  // File-level copyleft: fine while we use the files unmodified (lightningcss, a build tool).
  'MPL-2.0',
]);

/** Exceptions for one package each, with the reason. Keep this short. */
const PACKAGE_EXCEPTIONS = new Map([
  // ['name', 'reason'],
]);

function allowed(expression) {
  const expr = expression.trim().replace(/^\((.*)\)$/, '$1');
  if (/\sOR\s/i.test(expr)) return expr.split(/\s+OR\s+/i).some(allowed);
  if (/\sAND\s/i.test(expr)) return expr.split(/\s+AND\s+/i).every(allowed);
  return ALLOWED.has(expr.replace(/\+$/, ''));
}

// A fixed command with no user input, so running it through the shell is safe (needed for pnpm.cmd on Windows).
const raw = execSync('pnpm licenses list --json', { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const byLicence = JSON.parse(raw);

const failures = [];
let count = 0;
for (const [licence, packages] of Object.entries(byLicence)) {
  for (const pkg of packages) {
    count += 1;
    if (allowed(licence) || PACKAGE_EXCEPTIONS.has(pkg.name)) continue;
    failures.push(`${pkg.name}@${(pkg.versions ?? [pkg.version]).join(',')}: ${licence}`);
  }
}

if (failures.length > 0) {
  console.error(`Licence check failed: ${failures.length} package(s) outside the allow-list:`);
  for (const f of failures) console.error(`  - ${f}`);
  console.error('Replace the dependency, or record a reviewed exception in scripts/check-licences.mjs.');
  process.exit(1);
}
console.log(`Licence check passed: ${count} packages, licences: ${Object.keys(byLicence).sort().join(', ')}`);
