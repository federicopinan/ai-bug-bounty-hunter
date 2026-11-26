# Offline hunt skill mapper

```sh
python3 -B tools/scripts/hunt_skill_map.py XSS --technology React
```

The JSON output is advisory only; authorization is not assessed. Class and optional technology are looked up separately, case-insensitively. `suggested` lists upstream names, not recommendations that a skill is installed or safe to execute. `available` lists only regular `SKILL.md` files resolving within this script's workspace under `.claude/skills/`. `unmapped` means no upstream mapping; `mapped-but-unavailable` means none of the mapped skills could be verified. A `mapped` result may still have missing suggestions. No fallback equivalence is inferred. Availability can change after the check; inspect skill content and authorization independently before use.

This standalone utility does not launch probes, models or network requests, write files, or change hunt flows. It does not install skills. Its class and technology tables are adapted from `Claude-BugHunter/engine/skill_map.py`, under the source repository root `LICENSE`:

```text
MIT License

Copyright (c) 2026 Sachin Sharma

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
