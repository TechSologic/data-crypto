import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const pkg = JSON.parse(readFileSync('package.json', 'utf8'));
const out = resolve('.release');
mkdirSync(out, { recursive: true });
const npm = process.env.npm_execpath;
assert.ok(npm, 'Use npm run check:package');
const [pack] = JSON.parse(execFileSync(process.execPath, [
  npm, 'pack', '--json', '--ignore-scripts', '--pack-destination', out,
], { encoding: 'utf8' }));
assert.equal(pack.name, pkg.name);
assert.equal(pack.version, pkg.version);
assert.deepEqual(Object.keys(pkg.exports).sort(), ['.', './aws']);
const files = new Set(pack.files.map(f => f.path));
const expected = new Set(['package.json', 'LICENSE', 'README.md', 'ARCHITECTURE.md',
  'FORMAT.md', 'SECURITY.md', 'test/examples.ts']);
for (const source of readdirSync('src')) {
  assert.match(source, /^[a-z]+[.]ts$/);
  expected.add('src/' + source);
  expected.add('dist/' + source.replace(/\.ts$/, '.js'));
  expected.add('dist/' + source.replace(/\.ts$/, '.d.ts'));
}
assert.deepEqual(files, expected, 'Review missing or unexpected package contents');
for (const entry of Object.values(pkg.exports)) {
  for (const path of [entry.types, entry.default]) assert.ok(files.has(path.slice(2)), 'Missing ' + path);
}

const dir = mkdtempSync(join(tmpdir(), 'data-crypto-consumer-'));
const run = (...args) => execFileSync(process.execPath, args, { cwd: dir, stdio: 'inherit' });
try {
  writeFileSync(join(dir, 'package.json'), JSON.stringify({
    name: 'example-application', private: true, type: 'module',
    dependencies: { [pkg.name]: 'file:./candidate.tgz', ...pkg.peerDependencies },
    devDependencies: { typescript: pkg.devDependencies.typescript, '@types/node': pkg.devDependencies['@types/node'] },
  }));
  cpSync(join(out, pack.filename), join(dir, 'candidate.tgz'));
  cpSync('test', join(dir, 'test'), { recursive: true });
  cpSync('tsconfig.json', join(dir, 'tsconfig.json'));
  run(npm, 'install', '--ignore-scripts', '--no-audit', '--no-fund', '--prefer-offline');
  run('node_modules/typescript/bin/tsc', '-p', 'test/tsconfig.json');
  run('--test', ...readdirSync('test').filter(n => n.endsWith('.test.mjs')).map(n => 'test/' + n));
  console.log('Verified', pack.filename, pack.integrity);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
