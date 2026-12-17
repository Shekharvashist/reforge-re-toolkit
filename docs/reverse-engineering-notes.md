# Reverse-engineering notes: studying REA, building ReForge

## The project we studied

[morluto/rea](https://github.com/morluto/rea) — "REA: Reverse
Engineer Anything" (MIT license, TypeScript, CLI + MCP server).

What it does, from its README:

- You ask your coding agent about an app, game or website.
- REA looks inside it for the agent, using tools such as Hopper,
  Ghidra or IDA, and finds the code behind a feature.
- The agent reads the evidence — the code, where it is used, and
  what is still unknown — and can ask follow-up questions.
- The agent then explains the feature, or builds and tests a
  version for your project.

Coverage: native binaries, JavaScript/Electron apps, websites,
.NET assemblies, Android apps, firmware, and recorded runtime and
network activity. Agents connect through MCP; the same analysis is
available from the CLI. Results include the evidence and
limitations behind each conclusion.

## The idea worth keeping

1. **Agents need eyes inside software.** An MCP tool surface turns
   reverse engineering into something an agent can drive.
2. **Evidence, not vibes.** Every conclusion ships with the
   evidence behind it and what remains unknown.
3. **Reimagine, don't copy.** Understand a feature, then build your
   own version for your project.

## What ReForge does differently

ReForge is a clean-room, original implementation of that idea,
scoped to the step before the heavy decompilers:

- **First-look triage, not decompilation.** What is this target,
  what is inside it, where should the deep dive start? ELF/PE/APK/
  ZIP structure, entropy, strings, app-bundle layout, website
  markup — answered in seconds.
- **Zero dependencies.** Python standard library only. No Node, no
  npm install, no commercial tool licenses. Runs on a phone-sized
  VM as happily as on a workstation.
- **Same evidence contract.** Findings carry claim + evidence +
  confidence; every report lists limitations and next questions.
- **Agent-ready from day one.** CLI with `--json`, an MCP stdio
  server (`analyze_target`, `analyze_url`), and a `SKILL.md` that
  teaches an agent the workflow and the lawful-use boundaries.
- **English documentation.** README, skill, and notes are written
  in plain English for a global audience.

No REA code was copied. REA is MIT licensed (Copyright (c) 2026
morluto), which permits studying and building on its ideas;
ReForge's code is original and also MIT licensed.

## Roadmap toward REA-style depth

- Mach-O parsing and JS bundle analysis next.
- Compare mode for version-to-version changes.
- Optional bridges to jadx/Ghidra headless when they are installed,
  keeping the zero-dependency core intact.
