# ReForge

**Reverse engineer anything. With evidence. Then build your own version.**

ReForge is a lightweight, dependency-free reverse-engineering *triage*
toolkit for humans and coding agents. Point it at a file, an app
folder, or a website, and it tells you:

- **What it is** — ELF, PE, APK, Electron app, website, archive, and more
- **What is inside it** — sections, DEX files, native libraries,
  dependencies, script bundles, network endpoints
- **What the evidence is** — every finding ships with its evidence
  and a confidence level
- **What the limitations are** — what triage alone cannot prove
- **What to ask next** — where the deep dive should start

It is the first look before the heavy tools (Ghidra, IDA, Hopper,
jadx). No code is executed and nothing is uploaded — analysis runs
locally using only Python's standard library.

## Quick start

```bash
git clone https://github.com/Shekharvashist/reforge-re-toolkit.git
cd reforge-re-toolkit

# Triage a file or an app folder
PYTHONPATH=src python3 -m reforge analyze ./app.apk
PYTHONPATH=src python3 -m reforge analyze ./my-electron-app --out report.md

# Triage a website
PYTHONPATH=src python3 -m reforge url https://example.com

# Extract strings only
PYTHONPATH=src python3 -m reforge strings ./binary --min-length 8

# JSON report (for agents and scripts)
PYTHONPATH=src python3 -m reforge analyze ./binary --json
```

Example output:

```markdown
# ReForge evidence report

- **Target:** `app.apk`
- **Kind:** Android APK (ZIP container)
- **Size:** 24.1 MB
- **SHA-256:** `9f2c…`
- **Entropy:** 7.41 / 8.00

## Findings (claim + evidence)
- **This is an Android app; logic lives in DEX bytecode** (confidence: high)
  - Evidence: DEX files: classes.dex, classes2.dex
- **Content looks packed, compressed or encrypted** (confidence: medium)
  - Evidence: Overall Shannon entropy is 7.41 / 8.00

## Limitations
- Static triage only: no code was executed or decompiled.
```

## Use it from a coding agent (MCP)

ReForge ships an MCP stdio server, so agents can call triage as a tool:

```bash
PYTHONPATH=src python3 -m reforge mcp
```

Tools exposed:

| Tool | Purpose |
|---|---|
| `analyze_target` | Static triage of a local file or directory, with an evidence report |
| `analyze_url` | Triage of a website's initial HTML (JavaScript is not executed) |

A ready-made agent skill is included as well: [SKILL.md](SKILL.md).

## What it understands

| Target | Details |
|---|---|
| ELF (Linux/Android native) | Class, machine, entry point, headers, stripped check |
| PE (Windows EXE/DLL) | Machine, sections with per-section entropy (packing hint) |
| APK / JAR / ZIP | Entries, DEX files, native `.so` libraries, manifest |
| App directory | File statistics, largest files, `package.json`, Electron hints |
| Website | Title, headers, technology hints, script bundles, forms |
| Any file | SHA-256/MD5, entropy, ASCII + UTF-16 strings, URLs/emails/IPs |

## Background

This project was built by studying
[morluto/rea](https://github.com/morluto/rea) — "Reverse Engineer
Anything" (MIT licensed) — and rebuilding its core idea as a small,
original alternative: give agents reverse-engineering tools, and ship
every conclusion with evidence and limitations. ReForge's code is
entirely new, written in pure Python, and focused on fast first-look
triage instead of heavy decompilers. Detailed notes:
[docs/reverse-engineering-notes.md](docs/reverse-engineering-notes.md).

## Roadmap

- [ ] Mach-O header parsing (macOS/iOS binaries)
- [ ] JavaScript bundle analysis (webpack/Vite chunk maps, API endpoints)
- [ ] Compare mode: what changed between two versions
- [ ] Optional bridges to jadx / Ghidra headless when available
- [ ] HTML report output

## Responsible use

ReForge is for lawful research, education, interoperability, and
analysis of software you own or are authorized to examine. It is not
intended for unauthorized reverse engineering, license bypassing, or
creating cracks.

## License

MIT — see [LICENSE](LICENSE).
