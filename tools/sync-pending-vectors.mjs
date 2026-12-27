// Copies vector files that are not on bam.protocol's main branch yet into test/vectors/pending.
//
//     node tools/sync-pending-vectors.mjs <path to bam.protocol> <commit> <file>...
//
// The files are read from the commit itself (git show), not from the working tree, so what is copied is
// exactly what that commit holds. Records the commit in test/vectors/pending/SOURCE.md. Once the files are
// on main, tools/sync-vectors.mjs copies them into test/vectors, and this folder goes away.
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [source, ref, ...names] = process.argv.slice(2);
if (!source || !ref || names.length === 0 || names.some((name) => !/^[a-z0-9-]+\.json$/.test(name))) {
  console.error('usage: node tools/sync-pending-vectors.mjs <path to bam.protocol> <commit> <file>.json...');
  process.exit(2);
}
const git = (...parameters) => execFileSync('git', ['-C', source, ...parameters], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const commit = git('rev-parse', '--verify', ref + '^{commit}').trim();
const target = join(dirname(fileURLToPath(import.meta.url)), '..', 'test', 'vectors', 'pending');
mkdirSync(target, { recursive: true });
const sorted = [...names].sort();
for (const name of sorted) {
  writeFileSync(join(target, name), git('show', `${commit}:spec/vectors/${name}`).replaceAll('\r\n', '\n'));
}
writeFileSync(join(target, 'SOURCE.md'),
  '# Where these files come from\n\n' +
  'Copied from `spec/vectors` in https://github.com/BryanApellanes/bam.protocol at commit\n' +
  `\`${commit}\` by \`tools/sync-pending-vectors.mjs\`. That commit is not on bam.protocol's main branch yet,\n` +
  'so the files may still change in review. Do not edit them here; copy them again from the new commit.\n\n' +
  sorted.map((name) => `- \`${name}\`\n`).join(''));
console.log('copied', sorted.length, 'files from', commit);
