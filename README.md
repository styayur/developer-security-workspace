# Developer Security Workspace

Investigate SARIF findings on Windows. Follow a trace across source files, compare two scans and keep triage notes when a finding reappears.

[简体中文](README.zh-CN.md) · [Download](https://github.com/styayur/developer-security-workspace/releases/latest) · [Documentation](docs/architecture.md) · [Demo](docs/demo-workspace.md) · [Discussions](https://github.com/styayur/developer-security-workspace/discussions)

[![release](https://img.shields.io/github/v/release/styayur/developer-security-workspace)](https://github.com/styayur/developer-security-workspace/releases/latest)
[![build](https://github.com/styayur/developer-security-workspace/actions/workflows/ci.yml/badge.svg)](https://github.com/styayur/developer-security-workspace/actions/workflows/ci.yml)
[![license: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)

![Finding Debugger: native Monaco source and SARIF trace](docs/assets/desktop-trace-v1.png)

[Windows demo capture and provenance](docs/assets/README.md) · [Alpha assessment](https://github.com/styayur/styayur/blob/main/portfolio/maturity.json). Long-term use, upgrade and recovery still need independent review.

## Install

Download the Windows x64 NSIS installer and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/styayur/developer-security-workspace/releases). Windows 10/11 and WebView2 are required. Current v1.x releases use a self-signed Authenticode certificate; it does not provide public-CA trust or remove SmartScreen. The public certificate and checksums accompany the release. Do not automatically trust the certificate as a root. See [signature verification](docs/release.md).

## First investigation

Choose **Try Demo Workspace** to open two synthetic scans without installing scanners. Select **SQL data flow**, step through **Trace** and inspect **Fix**. Compare both runs in **Scan history**. [Demo guide](docs/demo-workspace.md)

1. Open a repository or import SARIF 2.1.0.
2. Filter SQLite-backed finding pages and open a finding in Monaco.
3. Choose a trace path, step through source/propagation/sink, and inspect rule, fix and raw evidence.
4. Compare scans with explained Native/Exact/Context/Relocated matches.
5. Save triage on a stable identity so decisions survive rescanning.

## Scanner matrix

Scanner binaries are installed separately and never silently downloaded by DSW.

| Producer | Input to DSW | Notes |
| --- | --- | --- |
| Semgrep | Native SARIF | Metrics disabled; user-selected rules/config |
| Trivy | Native SARIF | SCA, secrets, configuration, containers and licenses |
| TruffleHog | Trusted JSON adapter | Raw candidate values removed; verification follows scanner settings |
| Bandit | SARIF / trusted JSON adapter | Formatter fallback retains rule, severity, confidence and CWE |
| Gitleaks extension | Native SARIF file | Explicit approval; reviewed offline/read-only profile |
| CodeQL and other tools | Imported SARIF | CodeQL runtime remains user-provided; no engine bundled |

[Provider details and historical verified versions](docs/scanner-providers.md) · [Extension security boundary](docs/extension-model.md)

[Architecture and Security IR](docs/architecture.md) · [Database compatibility](docs/sqlite-integer-compatibility.md)

## Security and privacy

Source reads stay within the canonical workspace. Scanner processes use executable + argv, with bounded logs, deadlines and cancellation. SARIF/log redaction runs before persistence and UI log events. Context fingerprint metadata contains only hashes.

DSW has no account, telemetry, analytics or cloud storage. External scanners may have their own network/database/credential-verification behavior. Extension permission declarations are not an OS sandbox for a malicious native binary. [Security model](docs/security-model.md) · [Private vulnerability reporting](SECURITY.md).

## Known limits

- SARIF import streams through disk-backed staging with cancellation: 1 GiB input, 2 MiB per result/value, 8 MiB metadata. Scanner machine output remains capped at 128 MiB; full Raw inspection at 8 MiB.
- Duplicate ambiguous findings remain unmatched; v1 does not match across different rules or conflicting symbols.
- Extension execution currently supports the reviewed Gitleaks profile only; arbitrary native commands/custom converters are disabled.
- Full CodeQL database analysis is not bundled. Self-signed Authenticode is available for v1.x releases; public-CA trust and timestamping are not provided.
- 100k synthetic imports pass locally (about 1.32 GiB peak in a debug test); low-memory and independent machine validation remain separate from that synthetic measurement.

## Development

Use Node.js 22 (the CI version), pnpm 12.4.2 and stable Rust; native Windows development also needs C++ Build Tools and WebView2. From a full checkout:

```powershell
git clone https://github.com/styayur/developer-security-workspace.git
cd developer-security-workspace
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test
pnpm build
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml
pnpm tauri dev
```

Windows desktop validation additionally uses `--features desktop`. Build an installer with `pnpm tauri build` (MSVC C++ Build Tools required), or use the existing [GNU fallback](scripts/build-windows-gnu.ps1) with an installed GNU/MinGW toolchain. [CI and release operations](docs/release.md).

Generate performance inputs with `node scripts/generate-large-sarif.mjs 50000 work/large-50000.sarif`. [Benchmarks and limits](docs/performance.md).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), run the applicable checks above, and include a redacted reproduction plus version/platform and untested boundaries. Never commit real findings, source snapshots or credentials.

Use [Issues](https://github.com/styayur/developer-security-workspace/issues) for bugs and Discussions for usage questions. Report vulnerabilities privately through [SECURITY.md](SECURITY.md).

## Licensing

Application source: **AGPL-3.0-only** ([LICENSE](LICENSE)). Optional scanners retain their own terms and are not bundled. See [NOTICE](NOTICE.md), [third-party licenses](THIRD_PARTY_LICENSES.md), and [licensing](docs/licensing.md).

This project is not affiliated with or endorsed by any scanner vendor.
