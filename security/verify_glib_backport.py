import sys
import hashlib, json, tomllib
from pathlib import Path
root = Path(__file__).resolve().parents[1]
binding = json.loads((root / 'security/glib-provenance.json').read_text())
payload = root / 'vendor/glib'
assert {p.relative_to(payload).as_posix() for p in payload.rglob('*') if p.is_file()} == set(binding['payloadSha256']), 'payload inventory'
for name, expected in binding['payloadSha256'].items():
    assert hashlib.sha256((payload / name).read_bytes()).hexdigest() == expected, name
if 'localHardeningPatchSha256' in binding:
    assert hashlib.sha256((root / 'security/glib-local-hardening.patch').read_bytes()).hexdigest() == binding['localHardeningPatchSha256'], 'local hardening patch'
for name, expected in binding.get('auxiliarySha256', {}).items():
    assert hashlib.sha256((root / name).read_bytes()).hexdigest() == expected, name
manifest = tomllib.loads((root / 'src-tauri/Cargo.toml').read_text())
assert (root / 'src-tauri' / manifest['patch']['crates-io']['glib']['path']).resolve() == payload.resolve(), 'rollback patch must reference this payload'
# The original payload remains independently tested and available for rollback.
lock = tomllib.loads((root / 'security/glib-regression/Cargo.lock').read_text())
def runtime_identity(path):
    graph = tomllib.loads((root / path).read_text())
    [runtime] = [p for p in graph['package'] if p['name'] == 'glib']
    assert runtime['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
    assert runtime['version'] == '0.22.11'
    assert runtime['checksum'] == 'c9c4cbf1972a07741ae5ce9b23a582a90efc69745fc713f8b037b8d962f604da'
    return runtime['checksum']

assert runtime_identity('src-tauri/Cargo.lock') == runtime_identity('security/glib-runtime/Cargo.lock')
glib = [p for p in lock['package'] if p['name'] == 'glib']
assert len(glib) == 1 and glib[0]['version'] == '0.18.5' and 'source' not in glib[0] and 'checksum' not in glib[0], 'legacy regression GLib lock identity'
test_manifest = tomllib.loads((root / 'security/glib-regression/Cargo.toml').read_text())
assert (root / 'security/glib-regression' / test_manifest['dependencies']['glib']['path']).resolve() == payload.resolve(), 'legacy regression must compile the preserved payload'
source = (payload / 'src/variant_iter.rs').read_text()
assert 'let mut p: *mut libc::c_char' in source and '                &mut p,' in source
assert binding['version'] == '0.18.5'
sys.stdout.write('Verified GTK3-compatible GLib source backport: ' + binding['upstreamFix'] + '\n')
