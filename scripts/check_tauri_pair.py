from pathlib import Path
import json
import re
import tomllib

root = Path(__file__).resolve().parents[1]
web = root / "apps/desktop" if (root / "apps/desktop/package.json").exists() else root
cargo = root / "Cargo.lock" if (root / "Cargo.lock").exists() else web / "src-tauri/Cargo.lock"
native = tomllib.loads(cargo.read_text(encoding="utf-8"))["package"]
manifest = json.loads((web / "package.json").read_text(encoding="utf-8"))
deps = manifest.get("dependencies", {}) | manifest["devDependencies"]
pnpm = web / "pnpm-lock.yaml"
if pnpm.exists():
    text = pnpm.read_text(encoding="utf-8")
    locked = re.findall(r"^  '@tauri-apps/([\w-]+)@([^'(]+)'", text, re.M)
else:
    packages = json.loads((web / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    locked = [(k.split("/")[-1], v["version"]) for k, v in packages.items()
              if "/@tauri-apps/" in k and "version" in v]

for name in {"api", "cli"} | {n for n, _ in locked if n.startswith("plugin-")}:
    versions = {v for n, v in locked if n == name}
    key = "@tauri-apps/" + name
    if name == "api" and not versions and key not in deps:
        continue  # Applications using only the global API have no JS package.
    crate = "tauri" if name in ("api", "cli") else "tauri-" + name
    rust = {p["version"] for p in native if p["name"] == crate}
    if len(versions) != 1 or len(rust) != 1 or deps.get(key) not in versions:
        raise SystemExit(f"Check exact pins and duplicates for {key}: {versions} vs {rust}")
    js, rs = next(iter(versions)), next(iter(rust))
    if js.split(".")[:2] != rs.split(".")[:2]:
        raise SystemExit(f"Upgrade together: {key} {js}, {crate} {rs}")
    print(key, js, crate, rs)
