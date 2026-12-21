```
  ______  ______      ____                        __                              __                __                      __
/\  _  \/\__  _\    /\  _`\                     /\ \                            /\ \__            /\ \                    /\ \__
\ \ \L\ \/_/\ \/    \ \ \L\ \  __  __     __    \ \ \____    ___   __  __    ___\ \ ,_\  __  __   \ \ \___   __  __    ___\ \ ,_\    __   _ __
 \ \  __ \ \ \ \     \ \  _ <'/\ \/\ \  /'_ `\   \ \ '__`\  / __`\/\ \/\ \ /' _ `\ \ \/ /\ \/\ \   \ \  _ `\/\ \/\ \ /' _ `\ \ \/  /'__`\/\`'__\
  \ \ \/\ \ \_\ \__   \ \ \L\ \ \ \_\ \/\ \L\ \   \ \ \L\ \/\ \L\ \ \ \_\ \/\ \/\ \ \ \_\ \ \_\ \   \ \ \ \ \ \ \_\ \/\ \/\ \ \ \_/\  __/\ \ \/
   \ \_\ \_\/\_____\   \ \____/\ \____/\ \____ \   \ \_,__/\ \____/\ \____/\ \_\ \_\ \__\\/`____ \   \ \_\ \_\ \____/\ \_\ \_\ \__\ \____\\ \_\
    \/_/\/_/\/_____/    \/___/  \/___/  \/___L\ \   \/___/  \/___/  \/___/  \/_/\/_/\/__/ `/___/> \   \/_/\/_/\/___/  \/_/\/_/\/__/\/____/ \/_/
                                          /\____/                                            /\___/
                                          \_/__/                                             \/__/
```

> AI-assisted bug bounty hunting workspace. Recon → Hunt → Validate → Report.

# Hunter — Bug Bounty Hunting Environment

AI-assisted security research framework for public bug bounty programs
(HackerOne, Bugcrowd, Intigriti, Immunefi, and equivalents). Provides
methodology rules and playbooks, skill-driven workflows, a curated payload
library, target templates, and tooling bootstrap.

> **Operator role.** This is a hunter workspace, not a pentest deliverable.
> Optimize for *real-world exploitable impact* and payout, not for
> defense-in-depth findings or compliance writeups.
>
> **Hard limits.** Only test assets explicitly in the program's published
> scope. Never exfiltrate real user data, never DoS, never social-engineer.
> One out-of-scope request can get you banned.

---

## Quickstart

```bash
# 1. Bootstrap tooling (nuclei, subfinder, httpx, katana, sqlmap, ffuf, …)
make install                  # or ./install.sh

# 2. Pull wordlists (SecLists, OneListForAll, nuclei templates)
make wordlists

# Optional Kali/tooling smoke check (read-only; does not install anything)
tools/scripts/check-env.sh

# 3. Confirm the target is in scope
/scope <target>               # reads program policy, flags in/out-of-scope

# 4. Initialize the target workspace
/init <target> <program>      # e.g. /init acme.com hackerone

# 5. Recon
/recon <target>               # default: subdomains + live hosts + tech
/recon <target> --full        # + endpoints, JS, wayback, ports

# 6. Hunt
/hunt <target>                # all vectors
/hunt <target> --xss --sqli --idor   # specific vectors

# 7. Validate every lead
/validate <finding>

# 8. Report
/report <finding>             # writes to reports/<program>.md
# or create a draft directly:
tools/scripts/new-finding.sh High IDOR "Invoice download exposes other users" <target>

# Optional: log AI/script actions for the dashboard Flight Recorder
tools/scripts/log-event.sh <target> recon subfinder success "Discovered subdomains"

# Gate automation before running commands (strict deny on missing/invalid scope.json)
tools/scripts/scope-guard.sh <target> --url https://api.acme.com/v1/users --action recon

# Create evidence vault and generate a report draft from real evidence
tools/scripts/evidence-vault.sh init <target> finding-1 --title "IDOR exposes invoices" --severity High --type IDOR --endpoint /api/invoices/123
tools/scripts/evidence-vault.sh add <target> finding-1 --file ./request.http --kind request --description "Minimal PoC request"
tools/scripts/build-report.sh <target> finding-1
```

---

## Workflow

```
SCOPE  →  RECON  →  HUNT  →  VALIDATE  →  REPORT
   │         │         │          │           │
   │         │         │          │           └→ programs/{target}/vulns/confirmed/
   │         │         │          └→ programs/{target}/vulns/poc/
   │         │         └→ programs/{target}/vulns/nuclei-results.txt
   │         └→ programs/{target}/recon/
   └→ config/{target}-scope.md
```

Each phase has a dedicated skill. Don't skip phases. A bug found in HUNT that
failed VALIDATE is just noise.

Use `methodology/` during manual testing: start with `methodology/auth-matrix.md`
or `templates/target/auth-matrix.md` for role, tenant, ownership, and auth-state
coverage, then follow the relevant playbook for API, IDOR/BOLA, account takeover,
OAuth/SSO, or business logic testing.

---

## Skills

Skills are on-demand instructions loaded by the agent harness (Claude Code,
Pi, or compatible). They live in `.claude/skills/`.

| Skill | Trigger | Purpose |
|---|---|---|
| `bug-bounty-scope` | `/scope`, "is this in scope?" | Read & parse program policy, save in/out-of-scope assets |
| `bug-bounty-init` | `/init`, "new target", "setup workspace" | Create `programs/{target}/` scaffold, scope file, notes |
| `bug-bounty-recon` | `/recon`, "enumerate", "footprinting" | Subdomains, ports, tech, endpoints, JS, wayback |
| `bug-bounty-hunt` | `/hunt`, "start hunting" | Multi-vector testing (XSS, SQLi, IDOR, SSRF, RCE, auth bypass) |
| `bug-bounty-validate` | `/validate`, "verify", "POC" | Confirm exploitability and quantify impact |
| `bug-bounty-report` | `/report`, "writeup", "redactar" | HackerOne-style report with business impact |
| `bug-bounty-sqlmap` | `/sqlmap`, "SQL injection" | Safe SQLMap usage with bug-bounty guardrails |

See each skill's `SKILL.md` for the full contract.

---

## Rules (always-on)

These rules fire on every session. They encode the methodology that makes
the difference between a 5% validity ratio and a 60% one.

- **`rules/hunting.md`** — 20 rules of methodology. The non-negotiables:
  - **#1** Read full scope first. One out-of-scope request = potential ban.
  - **#2** Never hunt theoretical bugs. "Can an attacker do this RIGHT NOW?"
  - **#3** Kill weak findings fast (7-question gate, 30-second check).
  - **#6** Automation = highest duplicate rate. Manual finds unique bugs.
  - **#10** Sibling rule. Check every variant of `/api/user/{id}/...`.
  - **#11** A→B signal. Confirmed bug A = the dev made the same mistake
    elsewhere. Hunt for B within 20 minutes before writing the report.
  - **#18–20** Mobile, CI/CD, and SAML are the highest-density bug surfaces
    in 2025–2026 and get their own sections.

- **`rules/reporting.md`** — 12 rules on report quality. The non-negotiables:
  - **#1** No theoretical language. "An attacker can X by Y" — that's it.
  - **#3** Always include PoC. IDOR needs victim's actual data, not 200 OK.
  - **#5** Never submit from the always-rejected list (CSP missing,
    GraphQL introspection alone, open redirect alone, self-XSS, etc.).
  - **#9** Under 600 words. Triagers skim.
  - **#12** Title formula: `[Bug Class] in [Endpoint] allows [role] to [impact]`.

---

## Tools

The skills assume the following tools are on `$PATH`. `make install` will
fetch and place them in `~/tools` and `~/go/bin`.

For a safe Kali smoke check, run:

```bash
tools/scripts/check-env.sh
```

The check is read-only: it never installs packages or runs `sudo`. If required
tools are missing, it prints suggested `apt` and `go install` commands for you
to review and run manually.

| Phase | Tools |
|---|---|
| Recon | `subfinder`, `amass`, `assetfinder`, `httpx`, `dnsx`, `katana`, `waybackurls`, `gau`, `gospider` |
| Ports / tech | `nmap`, `whatweb`, `wappalyzer` |
| Fuzzing | `ffuf`, `wfuzz`, `gobuster`, `feroxbuster` |
| Parameter discovery | `paramspider`, `arjun` |
| Vuln scan | `nuclei`, `nikto` |
| SQLi | `sqlmap`, `ghauri` |
| XSS | `xsstrike`, `dalfox` |
| Secrets | `trufflehog`, `gitleaks`, `shhgit` |
| OAST | `interactsh-client` (open-source Burp Collaborator alternative) |
| Screenshots | `gowitness`, `aquatone` |
| Mobile | `apktool`, `jadx`, `frida`, `objection` |
| JWT | `jwt_tool`, `hashcat` |
| Proxy / intercept | `mitmproxy`, `Burp Suite` (manual) |

If a tool is missing, the skill will tell you what to install.

Required smoke-check tools: `subfinder`, `amass`, `httpx`, `nuclei`, `ffuf`,
`whatweb`, `jq`, `git`, and `curl`.

---

## MCP Servers — HackerOne + Bugcrowd

This workspace configures two read-only MCP servers so any AI harness
(Pi, Claude Code, Cursor, Codex, Claude Desktop, Opencode, Antigravity, …)
can query HackerOne and Bugcrowd platform data directly.

| Server | Purpose | Auth |
|---|---|---|
| `hackerone` | Programs, reports, assets, bounties, triage summaries | OAuth (client-specific `client_id`) |
| `bugcrowd` | Submissions, engagements, briefs (SSE stream) | Basic: API Key (user) + API Secret (pass) |

Both are **read-only** — they never modify your platform accounts.

### Config files in this workspace

- `.mcp.json` — Pi / Claude Code / generic MCP clients
- `.cursor/mcp.json` — Cursor (project-level)
- `MCP_SETUP.md` — step-by-step setup per platform

Never commit real API keys, client secrets, or OAuth tokens. Use environment
variables from `config/mcp.env.example` (copy to `config/mcp.env`) or your
harness's secrets store.

---

### Per-harness setup

#### Pi / Claude Code (`.mcp.json`)

The `.mcp.json` at the workspace root is picked up automatically by Pi and
Claude Code when they run in this directory:

```json
{
  "mcpServers": {
    "hackerone": {
      "command": "npx",
      "args": ["-y", "@hackerone/mcp-server"],
      "env": {
        "HACKERONE_CLIENT_ID": "${HACKERONE_CLIENT_ID}",
        "HACKERONE_CLIENT_SECRET": "${HACKERONE_CLIENT_SECRET}",
        "HACKERONE_OAUTH_CALLBACK_PORT": "9384"
      }
    },
    "bugcrowd": {
      "url": "https://stream.bugcrowd.com/mcp",
      "headers": {
        "Authorization": "Basic ${BUGCRWD_API_CREDENTIALS}"
      }
    }
  }
}
```

Then export your secrets:

```bash
export HACKERONE_CLIENT_ID="tu_client_id_de_cli"
export HACKERONE_CLIENT_SECRET="tu_client_secret"
export BUGCRWD_API_CREDENTIALS="$(printf '%s:%s' 'API_KEY' 'API_SECRET' | base64)"
```

Inside a session: `/mcp` → confirm `hackerone` and `bugcrowd` are active.

---

#### Cursor (`.cursor/mcp.json`)

Cursor reads `.cursor/mcp.json` from the project root. The file is already
in this workspace with the same two servers. Add your secrets to Cursor's
settings/env, then open `/mcp` in Cursor to verify both servers appear.

---

#### Codex (`~/.codex/config.toml`)

Codex uses TOML. Add to `~/.codex/config.toml` (create if missing):

```toml
mcp_oauth_callback_port = 9384

[mcp.servers.hackerone]
command = "npx"
args = ["-y", "@hackerone/mcp-server"]
env = { HACKERONE_CLIENT_ID = "tu_client_id_codex", HACKERONE_CLIENT_SECRET = "tu_secret" }

[mcp.servers.bugcrowd]
url = "https://stream.bugcrowd.com/mcp"
headers = { Authorization = "Basic TU_CREDENTIAL_BASE64" }
```

The `mcp_oauth_callback_port` must be **above every `[section]` header**.
Codex has its own OAuth `client_id` — do not reuse the Desktop/Web one.

Verify inside a Codex session: `/mcp` → `hackerone` and `bugcrowd` listed.

---

#### Claude Desktop

Config location depends on OS:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%/Claude/claude_desktop_config.json`
- Linux: `~/.config/Claude/claude_desktop_config.json`

Add the servers (same JSON shape as `.mcp.json`), using the Desktop/Web
`client_id` (`kvb8pI7eB_bqFRGCFdgfSZZ6S2rb8ZYn6YpOwlm9x2Y`) for HackerOne
OAuth, then restart Claude Desktop.

---

#### Opencode / Antigravity / others

Most harnesses accept an `.mcp.json` (or `mcp.json`) at project root or in
their config dir, using the same JSON shape shown above. Copy `.mcp.json` to
the location your harness expects and set the env vars.

---

### Platform setup before connecting

#### HackerOne
1. Obtain the OAuth `client_id` that matches your harness:
   - **CLI / Codex / Pi**: your org's CLI client_id from HackerOne settings
   - **Desktop / Web**: `kvb8pI7eB_bqFRGCFdgfSZZ6S2rb8ZYn6YpOwlm9x2Y`
   - These are **not interchangeable** — wrong id = OAuth redirect fails.
2. Export `HACKERONE_CLIENT_ID` and `HACKERONE_CLIENT_SECRET`.
3. Complete the OAuth browser flow when prompted.
4. Tools available: `get_current_user`, `list_programs`, `list_assets`,
   `get_asset`, `search_reports`, `get_report`, `report_summary`, and more.

#### Bugcrowd AI Connect
1. Log in to https://tracker.bugcrowd.com
2. Open your Security Program → Program Settings → Integrations → **AI Connect** → Enable
3. Profile Icon → API Credentials → Create New Credentials → name it
   `AI Connect - Hunter Workspace`
4. Copy **API Key** and **API Secret** immediately (shown once only).
5. Export `BUGCRWD_API_CREDENTIALS` as base64(`API_KEY:API_SECRET`).
6. Server URL: `https://stream.bugcrowd.com/mcp`

Resources: submissions, engagements, briefs — governed by your existing
Bugcrowd permissions (least privilege).

---

### Verification

From any harness session in this workspace:

```bash
/mcp
```

Expected: `hackerone` and `bugcrowd` both listed as active servers. Then:

```
"Lista mis programas de HackerOne"      → list_programs
"Muestra las submissions nuevas"         → Bugcrowd submissions query
```

---

## Payloads

Curated payload library at `payloads/`, organized by vulnerability class.
Sourced and cross-checked against
[PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
and [PortSwigger Web Security Academy](https://portswigger.net/web-security).

| Class | File | Priority |
|---|---|---|
| XSS | `payloads/xss.md` | P2 |
| SQL Injection | `payloads/sqli.md` | P0 |
| SSRF | `payloads/ssrf.md` | P2 |
| IDOR | `payloads/idor.md` | P1 |
| Command Injection | `payloads/cmd-injection.md` | P0 |
| JWT | `payloads/jwt.md` | P1 |
| Auth Bypass | `payloads/auth-bypass.md` | P1 |
| SSTI | `payloads/ssti.md` | P1 |
| LFI / RFI | `payloads/lfi-rfi.md` | P1 |
| XXE | `payloads/xxe.md` | P2 |
| OAuth | `payloads/oauth.md` | P1 |

When you need scale beyond these lists, see `wordlists/REFERENCES.md` for
full upstream collections (SecLists, OneListForAll, fuzz4bounty).

---

## Methodology and Templates

- `methodology/` contains focused manual testing playbooks and the reusable auth
  matrix. Use it before testing auth, IDOR/BOLA, API, OAuth/SSO, account
  takeover, or business logic surfaces.
- `templates/target/` contains target-local templates for `auth-matrix.md`,
  `hunt-session.md`, `evidence-log.md`, and the machine-readable `scope.json`
  Scope Guard companion. Keep human policy notes in `scope.md`; use
  `scope.json` to gate automation.
- `tools/scripts/new-finding.sh` creates HackerOne-style Markdown finding drafts
  under `programs/<target>/vulns/` or the current directory.
- `dashboard/` provides a local read-only Astro dashboard for programs,
  findings, and activity. Run it with `docker compose up -d --build`.
- `tools/scripts/log-event.sh` appends structured Flight Recorder events to
  `programs/<target>/activity/events.jsonl`; these appear in `/api/activity`
  and the dashboard Activity Feed.
- `tools/scripts/scope-guard.sh` validates `--host` or `--url` plus an action
  against `programs/<target>/scope.json`; denied or unvalidated scope exits
  nonzero and emits a JSON decision. Candidate hosts/URLs must be concrete
  values (no `*`, `?`, `[`, or `]`). `type: "path"` rules match a canonicalized
  URL path (case folding, slash collapse, percent-decoding with a bounded
  decode limit, and `.` / `..` resolution); malformed path encoding denies
  closed with `malformed url path`. `outOfScope` rules are deny-first: a
  matching rule without `actions` blocks every action and cannot be overridden
  by a later broad `inScope` rule.
- Malformed `outOfScope` entries deny the policy instead of silently ignoring an
  exclusion. Each entry must be an object with a nonempty `pattern`, an optional
  `type` of `host`, `url`, or `path`, and, when supplied, an `actions` array of
  supported actions. Fix the policy before rerunning the guard.
- `tools/scripts/evidence-vault.sh` manages per-finding vaults under
  `programs/<target>/vulns/poc/<finding_id>/`. `tools/scripts/build-report.sh`
  turns vault metadata and evidence files into `reports/<target>-<finding_id>.md`
  without inventing missing exploit details. Use `--strict` to fail report
  generation when required metadata, reproduction/impact text, or evidence files
  are missing. Evidence copies are capped at 10MB by default; override with
  `EVIDENCE_VAULT_MAX_BYTES=<bytes>` when a program explicitly requires a
  different local limit.
- `tools/scripts/evidence-vault.sh import-exchange <target> <finding_id> --file exchange.json`
  stores a captured HTTP exchange as redacted evidence. It never sends the
  request; the stored copy is altered, so treat it as a redacted summary rather
  than raw proof. Recognizable credentials (query parameters, JSON fields such
  as `"password"`, cookie and token headers) are replaced with `[REDACTED]`.
  Detection is best effort and incomplete: unknown secret formats, sensitive
  paths, and hostnames can remain, so review the artifact before sharing it.

Evidence safety: `evidence-vault.sh init` only creates a new vault. Repeating it
for an existing finding fails without resetting metadata or evidence; use `add`
and `list` for existing vaults. Report output rejects paths resolving outside
`reports/`, including dangling symlinks. These checks do not make local writes
safe against concurrent hostile filesystem changes.

Run the dependency-free evidence regression tests locally with:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/tests -v
```

These tests use disposable repository copies outside the workspace and do not
contact targets or modify real program/report data.

---

## Wordlists

| File | Size | Use |
|---|---|---|
| `wordlists/api-endpoints.txt` | 266 | API path discovery |
| `wordlists/common.txt` | 4.7k | Sensitive files, dotfiles, config leaks |
| `wordlists/params.txt` | 6.4k | Parameter name discovery |
| `wordlists/raft-medium-dirs.txt` | ~30k | Directory brute-force |
| `wordlists/sensitive-files.txt` | 68 | High-signal sensitive paths |

For larger wordlists, `wordlists/REFERENCES.md` lists recommended upstreams
and install commands.

---

## Directory Structure

```
.
├── README.md                       # This file
├── CLAUDE.md                       # Agent persona & always-on identity
├── Makefile                        # install / update-wordlists / update-templates
│
├── .claude/skills/                 # Skills (one folder per skill)
│   ├── bug-bounty-scope/
│   ├── bug-bounty-init/
│   ├── bug-bounty-recon/
│   ├── bug-bounty-hunt/
│   ├── bug-bounty-validate/
│   ├── bug-bounty-report/
│   └── bug-bounty-sqlmap/
│
├── rules/                          # Always-on methodology rules
│   ├── hunting.md
│   └── reporting.md
│
├── methodology/                    # Auth matrix and manual testing playbooks
│
├── prompts/                        # Standalone prompt templates (optional,
│                                   # most flows are now skills)
│
├── payloads/                       # Curated payload library
│
├── wordlists/                      # Compact starter wordlists + REFERENCES
│
├── config/                         # Per-program & per-tool configuration
│   ├── nuclei/
│   └── wordlists/
│
├── programs/                       # Per-target workspaces
│   └── {target}/
│       ├── scope.md
│       ├── notes.md
│       ├── recon/
│       │   ├── subdomains.txt
│       │   ├── live-hosts.txt
│       │   ├── ports.txt
│       │   ├── tech-stack.txt
│       │   ├── endpoints.txt
│       │   ├── js-files.txt
│       │   └── wayback.txt
│       ├── screenshots/
│       └── vulns/
│           ├── findings.md
│           ├── tracker.md
│           ├── poc/
│           └── confirmed/
│
├── tools/                          # Local helper scripts
│   └── scripts/                    # recon.sh, hunt.sh, check-env.sh, new-finding.sh
│
├── templates/                      # Boilerplate files for new targets
│   └── target/                     # auth-matrix, hunt-session, evidence-log
│
├── reports/                        # Generated reports (per-program)
│
├── docs/                           # Misc documentation
│
├── hooks/                          # Harness hooks (if supported)
│
```

---

## Conventions

- **Target naming.** Lowercase, no protocol. `acme.com` not `Acme Corp` and
  not `https://acme.com`. Subdomains are targets of their own:
  `api.acme.com`, `admin.acme.com`.
- **Scope files live in `config/{target}-scope.md`** with explicit in-scope
  and out-of-scope lists quoted from the program policy.
- **Findings live in `programs/{target}/vulns/tracker.md`**, one row per
  finding with status (`NEW`, `VALIDATED`, `REPORTED`, `DUPLICATE`,
  `CLOSED`, `RESOLVED`, `INVALID`).
- **Reports live in `reports/{program}.md`**, sorted from highest business
  impact to lowest.
- **Evidence lives alongside the finding** in `programs/{target}/vulns/poc/`
  with HTTP logs, screenshots, payloads, and a one-paragraph context note.
- **Do not commit real bug screenshots with user data**. Strip or redact
  any PII before committing.

---

## Quality Gates

Before writing a report, every finding must pass:

- [ ] Vulnerability is **confirmed exploitable**, not theoretical
- [ ] PoC generates **real impact** (not just `alert(1)` or `200 OK`)
- [ ] Evidence captured (HTTP request/response, screenshot, payload output)
- [ ] Duplication check done (CVE, HackerOne Hacktivity, public writeups)
- [ ] **Target verified in scope** (re-read `scope.md`, do not assume)
- [ ] CVSS vector calculated for High/Critical
- [ ] CWE identified and justified
- [ ] Business impact quantified (financial, data, compliance, reputational)

---

## Anti-Patterns

- "I found a potential XSS" — without PoC, this is Informational at best.
- Reporting CSP/HSTS/CORS missing as standalone bugs — almost always N/A.
- Submitting self-XSS, GraphQL introspection alone, open redirect alone.
- Chaining weak findings with "could be escalated to..." speculation.
- Running `nuclei -severity critical` on a fresh target and submitting the
  output verbatim. That's a duplicate factory, not a hunt.
- Exfiltrating more data than the PoC requires.
- Re-testing resolved findings without first checking the bounty program's
  re-test policy (some explicitly forbid it).

---

## License

Apache-2.0. See header in `CLAUDE.md`.

## References

- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [HackerOne Hacker101](https://www.hacker101.com/)
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [SecLists](https://github.com/danielmiessler/SecLists)
- [ProjectDiscovery Nuclei Templates](https://github.com/projectdiscovery/nuclei-templates)
