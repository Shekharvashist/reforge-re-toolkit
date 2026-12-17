# ReForge

**Reverse engineer karo. Evidence ke saath. Phir apna version banao.**

ReForge is a lightweight, dependency-free reverse-engineering *triage*
toolkit for humans and coding agents. Point it at a file, an app
folder or a website, and it tells you:

- Ye hai kya — ELF, PE, APK, Electron app, website, archive…
- Andar kya hai — sections, DEX files, native libraries, dependencies,
  script bundles, network endpoints
- Evidence kya hai — har finding ke saath uska saboot aur confidence
- Limitations kya hain — triage kya *nahi* bata sakta
- Next questions — deep dive kahan se shuru karein

It is the first look before the heavy tools (Ghidra, IDA, Hopper,
jadx). No code is executed, nothing is uploaded — analysis runs
locally with Python's standard library only.

## Quick start

```bash
git clone https://github.com/Shekharvashist/reforge-re-toolkit.git
cd reforge-re-toolkit

# Kisi file ya app folder ki triage
PYTHONPATH=src python3 -m reforge analyze ./app.apk
PYTHONPATH=src python3 -m reforge analyze ./my-electron-app --out report.md

# Website ki triage
PYTHONPATH=src python3 -m reforge url https://example.com

# Sirf strings
PYTHONPATH=src python3 -m reforge strings ./binary --min-length 8

# JSON report (agents/scripts ke liye)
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

| Tool | Kaam |
|---|---|
| `analyze_target` | Local file/directory ki static triage + evidence report |
| `analyze_url` | Website ke initial HTML ki triage (JS execute nahi hota) |

Agent ke liye ready-made skill bhi hai: [SKILL.md](SKILL.md).

## What it understands

| Target | Details |
|---|---|
| ELF (Linux/Android native) | class, machine, entry point, headers, stripped check |
| PE (Windows EXE/DLL) | machine, sections + per-section entropy (packing hint) |
| APK / JAR / ZIP | entries, DEX files, native `.so` libraries, manifest |
| App directory | file stats, largest files, `package.json`, Electron hints |
| Website | title, headers, tech hints, script bundles, forms |
| Any file | SHA-256/MD5, entropy, ASCII + UTF-16 strings, URLs/emails/IPs |

## Background

Ye project [morluto/rea](https://github.com/morluto/rea) — "Reverse
Engineer Anything" (MIT licensed) — ko study karke banaya gaya ek
chhota, original alternative hai. REA ka core idea liya gaya hai:
agent ko reverse-engineering tools do, aur har conclusion ke saath
evidence + limitations do. Lekin ReForge ka code poori tarah naya hai,
Python stdlib mein hai, aur heavy decompilers ki jagah fast first-look
triage par focus karta hai. Detail notes:
[docs/reverse-engineering-notes.md](docs/reverse-engineering-notes.md).

## Roadmap

- [ ] Mach-O header parsing (macOS/iOS binaries)
- [ ] JS bundle analysis (webpack/vite chunk map, API endpoints)
- [ ] Compare mode: do versions ke beech kya badla
- [ ] Optional bridges: jadx / Ghidra headless jab available hon
- [ ] HTML report output

## Responsible use

ReForge sirf lawful research, education, interoperability aur apne
ya authorized software ke analysis ke liye hai. Kisi aur ke software
ko bina permission reverse engineer karna, license bypass karna, ya
cracks banana is project ka maksad nahi hai.

## License

MIT — see [LICENSE](LICENSE).
