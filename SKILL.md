---
name: reforge-triage
description: Reverse-engineering triage for a file, app folder or website. Use when asked how an app/feature works, what a binary/APK/website is built with, or before a deep dive with Ghidra/jadx/IDA. Produces findings with evidence, limitations and next questions. Only for software the user owns or is authorized to examine.
---

# ReForge triage skill

## When to use

- "Ye app/feature kaise kaam karta hai?"
- "Is APK/binary/website ke andar kya hai?"
- Kisi feature ko apne project ke liye dobara banana ho, pehle samajhna ho
- Deep tools (Ghidra, IDA, Hopper, jadx) se pehle first look chahiye ho

## How

1. Target confirm karo: local file, app directory, ya URL.
   Sirf wahi software analyze karo jo user ka hai ya jiske liye
   user ke paas permission hai.
2. Triage chalao:
   - File/directory: `reforge analyze <path> --json`
   - Website: `reforge url <url> --json`
   - Ya MCP server (`reforge mcp`) ke `analyze_target` / `analyze_url` tools.
3. Report ko aise present karo:
   - Pehle kind + size + hash (pehchan)
   - Phir findings, har finding ke saath uska evidence aur confidence
   - Phir limitations — triage kya prove nahi karta, saaf bolo
   - Aakhir mein next questions / deep-dive plan
4. Agar user feature rebuild karna chahta hai, to evidence se
   behaviour samjho aur **original** implementation likho.
   Dusre ka code copy mat karo; idea aur behaviour samajhna hi
   reverse engineering hai.

## Rules

- Code execute mat karo; triage static hai, waisa hi rakho.
- Entropy/strings hints ko proof mat bano — confidence label rakho.
- Secrets dikhein (tokens, keys) to report mein mask karo, share mat karo.
- License bypass, cracks, DRM todna — mana karo, lawful alternative do.
