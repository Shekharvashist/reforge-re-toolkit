---
name: reforge-triage
description: Reverse-engineering triage for a file, app folder or website. Use when asked how an app/feature works, what a binary/APK/website is built with, or before a deep dive with Ghidra/jadx/IDA. Produces findings with evidence, limitations and next questions. Only for software the user owns or is authorized to examine.
---

# ReForge triage skill

## When to use

- "How does this app or feature work?"
- "What is inside this APK, binary, or website?"
- A feature needs to be rebuilt for the user's own project and must
  be understood first
- A first look is needed before deep tools (Ghidra, IDA, Hopper, jadx)

## How

1. Confirm the target: a local file, an app directory, or a URL.
   Only analyze software the user owns or is authorized to examine.
2. Run triage:
   - File/directory: `reforge analyze <path> --json`
   - Website: `reforge url <url> --json`
   - Or use the MCP server (`reforge mcp`) tools `analyze_target`
     and `analyze_url`.
3. Present the report in this order:
   - Identity first: kind, size, and hash
   - Findings, each with its evidence and confidence level
   - Limitations — state clearly what triage does not prove
   - Next questions and a deep-dive plan
4. If the user wants to rebuild a feature, understand the behaviour
   from the evidence and write an **original** implementation.
   Never copy another project's code; understanding the idea and
   behaviour is what reverse engineering means.

## Rules

- Never execute the target; triage is static and stays static.
- Never present entropy or string hints as proof — keep the
  confidence label attached.
- If secrets appear (tokens, keys), mask them in reports and never
  share them.
- Refuse license bypassing, cracks, and DRM removal; offer a lawful
  alternative instead.
