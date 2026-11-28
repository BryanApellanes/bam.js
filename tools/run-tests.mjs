// Runs the Node test suite and fails when no test ran, or when a test was skipped anywhere but on Windows
// (where the Unix file-mode test is skipped by design).
//
//     node tools/run-tests.mjs
import { spawnSync } from 'node:child_process';
import { readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const files = ['test', join('test', 'node')].flatMap((directory) =>
  readdirSync(join(root, directory)).filter((name) => name.endsWith('.test.js')).sort().map((name) => join(directory, name)));
const result = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...files], { cwd: root, encoding: 'utf8' });
process.stdout.write(result.stdout);
process.stderr.write(result.stderr);
const count = (name) => Number(new RegExp(`^# ${name} (\\d+)$`, 'm').exec(result.stdout)?.[1] ?? NaN);
const [tests, passed, failed, skipped] = ['tests', 'pass', 'fail', 'skipped'].map(count);
const allowedSkips = process.platform === 'win32' ? 1 : 0;
let problem = null;
if (result.status !== 0 || failed !== 0) problem = 'tests failed';
else if (!(tests > 0) || passed + skipped !== tests) problem = 'no tests ran, or the counts do not add up';
else if (skipped > allowedSkips) problem = `${skipped} tests were skipped; at most ${allowedSkips} may be on this platform`;
console.log(`\n${files.length} files, ${tests} tests, ${passed} passed, ${failed} failed, ${skipped} skipped`);
if (problem) {
  console.error('FAILED: ' + problem);
  process.exit(1);
}
