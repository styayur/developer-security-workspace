const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');

const root = path.resolve(__dirname, '..');
const monaco = fs.realpathSync(path.join(root, 'node_modules/monaco-editor'));
const monacoRequire = createRequire(path.join(monaco, 'package.json'));
const dompurify = path.dirname(path.dirname(monacoRequire.resolve('dompurify')));
const version = JSON.parse(fs.readFileSync(path.join(dompurify, 'package.json'), 'utf8')).version;
const sanitizer = fs.readFileSync(path.join(monaco, 'esm/vs/base/browser/domSanitize.js'), 'utf8');

assert.equal(version, '3.5.1');
assert.match(sanitizer, /import purify_default from ['"]dompurify['"]/u);

const assets = path.join(root, 'dist/assets');
const scripts = fs.readdirSync(assets).filter((name) => name.endsWith('.js'));
const versions = scripts.flatMap((name) =>
  Array.from(
    fs.readFileSync(path.join(assets, name), 'utf8').matchAll(/\.version\s*=\s*["'`](3\.[45]\.\d+)["'`]/gu),
    ([, bundledVersion]) => bundledVersion
  )
);
assert(versions.includes(version), 'built assets must include the patched sanitizer');
assert(!versions.includes('3.4.17'), 'embedded vulnerable DOMPurify in built assets');
console.log('Verified the installed and bundled Monaco sanitizer:', version);
