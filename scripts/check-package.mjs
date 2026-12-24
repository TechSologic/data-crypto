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
assert.deepEqual(Object.keys(pkg.exports).sort(), ['.', './attachments', './aws', './checksums', './proofs']);
const files = new Set(pack.files.map(f => f.path));
const guides = ['README.md', 'ARCHITECTURE.md', 'AUDITOR-GUIDE.md', 'COMPATIBILITY.md',
  'CONTRIBUTING.md', 'DEVELOPER.md', 'FORMAT.md', 'RELEASING.md', 'REVIEW-WORKSHEET.md', 'SECURITY.md'];
const expected = new Set(['package.json', 'LICENSE', 'test/examples.ts', ...guides]);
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

// Guides use root-relative file names, simple heading slugs and fenced TypeScript modules.
function checkGuides(consumer) {
  const installed = join(consumer, 'node_modules', pkg.name);
  let snippets = 0;
  let links = 0;
  for (const name of guides) {
    const text = readFileSync(join(installed, name), 'utf8');
    assert.equal(text, readFileSync(name, 'utf8'), 'Packaged guide differs from source: ' + name);
    for (const [, block] of text.matchAll(/^```(?:ts|typescript)\r?\n([\s\S]*?)^```\s*$/gm)) {
      writeFileSync(join(consumer, 'test', 'guide-' + (++snippets) + '.ts'), block);
    }
    for (const [, href] of text.matchAll(/\[[^\]\n]+\]\(([^)\s]+)\)/g)) {
      if (/^https?:/.test(href)) continue;
      const [path, fragment] = href.split('#');
      const target = path || name;
      assert.ok(files.has(target), name + ' points outside the package: ' + href);
      if (fragment) {
        const doc = readFileSync(join(installed, target), 'utf8');
        const ids = Array.from(doc.matchAll(/^#{1,6} +(.+)$/gm),
          ([, title]) => title.toLowerCase().replace(/[^\w -]/g, '').replaceAll(' ', '-'));
        assert.ok(ids.includes(fragment), name + ' points to a missing heading: ' + href);
      }
      links++;
    }
  }
  assert.ok(snippets > 0 && links > 0, 'No examples or links found in the guides');
  console.log('Checked', guides.length, 'guides and', links, 'local links. Compiling', snippets, 'examples.');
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
  checkGuides(dir);
  run('node_modules/typescript/bin/tsc', '-p', 'test/tsconfig.json');
  run('--test', ...readdirSync('test').filter(n => n.endsWith('.test.mjs')).map(n => 'test/' + n));
  console.log('Verified', pack.filename, pack.integrity);
} finally {
  rmSync(dir, { recursive: true, force: true });
}
