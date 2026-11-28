// Copies the known-answer vectors from a bam.protocol checkout into test/vectors.
//
//     node tools/sync-vectors.mjs <path to bam.protocol>
//
// Records the commit they came from in test/vectors/SOURCE.md. The checkout must have no uncommitted
// changes under spec/vectors, so the recorded commit really is what was copied.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const source = process.argv[2];
if (!source || process.argv.length !== 3) {
  console.error('usage: node tools/sync-vectors.mjs <path to bam.protocol>');
  process.exit(2);
}
const git = (...parameters) => execFileSync('git', ['-C', source, ...parameters], { encoding: 'utf8' }).trim();
if (git('status', '--porcelain', '--', 'spec/vectors')) {
  console.error('spec/vectors has uncommitted changes; commit them first.');
  process.exit(1);
}
const commit = git('rev-parse', 'HEAD');
const vectors = join(source, 'spec', 'vectors');
const target = join(dirname(fileURLToPath(import.meta.url)), '..', 'test', 'vectors');
mkdirSync(target, { recursive: true });
const names = readdirSync(vectors).filter((name) => name.endsWith('.json')).sort();
for (const name of names) {
  const data = readFileSync(join(vectors, name), 'utf8').replaceAll('\r\n', '\n');
  writeFileSync(join(target, name), data);
}
writeFileSync(join(target, 'SOURCE.md'),
  '# Where these files come from\n\n' +
  'Copied from `spec/vectors` in https://github.com/BryanApellanes/bam.protocol at commit\n' +
  `\`${commit}\` by \`tools/sync-vectors.mjs\`. Do not edit them here.\n\n` +
  names.map((name) => `- \`${name}\`\n`).join(''));
console.log('copied', names.length, 'files from', commit);
