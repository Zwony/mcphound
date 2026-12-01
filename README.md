<p align="center">
  <img src="assets/logo-horizontal.png" alt="mcphound" width="440">
</p>

<p align="center">
  <strong>Multi-identity authorization scanner for MCP servers.</strong>
</p>

<p align="center">
  <a href="https://github.com/Zwony/mcphound/actions/workflows/ci.yml"><img src="https://github.com/Zwony/mcphound/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=Zwony_mcphound"><img src="https://sonarcloud.io/api/project_badges/measure?project=Zwony_mcphound&metric=alert_status" alt="Quality Gate"></a>
  <a href="https://github.com/Zwony/mcphound/releases"><img src="https://img.shields.io/github/v/release/Zwony/mcphound?include_prereleases&sort=semver&color=2dd4bf" alt="Release"></a>
  <a href="https://goreportcard.com/report/github.com/Zwony/mcphound"><img src="https://goreportcard.com/badge/github.com/Zwony/mcphound" alt="Go Report Card"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Zwony/mcphound?color=blue" alt="License"></a>
</p>

[![M8ven Score](https://m8ven.ai/badge/mcp/zwony-mcphound-dtuh4z?v=db16d158acf0e9225e815360be1764eb)](https://m8ven.ai/mcp/zwony-mcphound-dtuh4z?s=readme)

---

`mcphound` connects to a [Model Context Protocol](https://modelcontextprotocol.io) server as several distinct identities at once and systematically checks whether one identity can reach another's data or privileged functions. It finds **broken object-level authorization (BOLA / IDOR)** and **broken function-level authorization (BFLA)** — the access-control bugs that classic prompt-injection and tool-poisoning scanners don't look for.

> [!WARNING]
> **Beta software.** `mcphound` is under active development. Output format, flags, and detection heuristics may change between releases. See the [legal notice](#legal-notice--authorized-use-only) before running it against any server.

---

## See it in action

`mcphound` scanning the bundled vulnerable demo server — three cross-identity reads, all confirmed:

<p align="center"><img src="assets/mcphound.gif" alt="mcphound scanning a vulnerable MCP server" width="760"></p>

```text
ID           KIND  SEVERITY STATUS      TOOL              ACTING->OWNER
4ac22dd2bb7b BOLA  high     CONFIRMED   get_role_request  user1->user2
3fec13424486 BOLA  high     CONFIRMED   get_role_request  user1->admin
47e85c6006eb BOLA  high     CONFIRMED   get_role_request  user2->admin
```

Reproduce it in two commands — no external target, no Docker. See [`DEMO.md`](DEMO.md).

## Why

Most MCP security tooling today looks at a server *statically* — tool descriptions, prompt-injection surface, supply chain. But MCP servers increasingly expose **stateful, multi-tenant tools** (`get_order`, `read_document`, `delete_project`, …). The hard bugs there are the same ones that plague every multi-tenant API: *identity A can act on identity B's objects.*

`mcphound` is built specifically for that gap. It is **dynamic** (it actually calls the tools), **multi-identity** (it reasons across several real sessions), and **ownership-aware** (it establishes which identity owns which resource before testing cross-access).

## What it detects

| Class | Name | What it means |
|---|---|---|
| **BOLA / IDOR** | Broken Object Level Authorization | A non-privileged identity successfully reads/mutates a resource owned by a *different* identity. |
| **BFLA** | Broken Function Level Authorization | A tool that works for a privileged identity also works for a non-privileged one (a function that should be gated isn't). |

Findings are reported at four confidence tiers:

| Status | Meaning |
|---|---|
| `CONFIRMED` | Cross-identity access reproduced and the returned data matches the owner's real resource. |
| `SUSPECTED` | Access succeeded, but automated confirmation wasn't possible (e.g. mutating tools, BFLA). Needs manual review. |
| `LOW_CONFIDENCE` | Weak signal only (e.g. content-diff heuristic). Triage before trusting. |
| `ROBUST` | The server correctly denied the cross-identity attempt. (The good outcome.) |

## How it works

```
profiles.yaml ──▶ connect N identities (streamable-HTTP MCP)
                      │
                      ▼
          verify identity separation   ◀── aborts before any write if two
                      │                     profiles resolve to the same identity
                      ▼
            load + classify tool manifest   (create / read / write / delete / unknown)
                      │
                      ▼
          discover resource ownership
            • by creation  (writes a test resource per identity)
            • by owner field  (owner_id / user_id / …)
            • by content diff  (list-tool overlap heuristic)
                      │
                      ▼
          build cross-identity test matrix  (BOLA + BFLA candidates)
                      │
                      ▼
          verify  →  re-test, compare against owner's real data, tier confidence
                      │
                      ▼
          report (terminal | json | sarif | markdown)   +   auto-cleanup test resources
```

## Safety model

`mcphound` is an *active* tester — it sends real requests to a live server. It is built to fail safe:

- **Scope allowlist** — it will only talk to URLs you pass in `--scope`. Everything else is refused.
- **Read-only by default** — resource creation needs `--allow-write`; deletion needs `--allow-delete`.
- **Explicit confirmation** — any discovery write prompts for `[y/N]` unless you pass `--yes`.
- **Rate limited** — 5 requests/second by default (`--rate`).
- **Dry-run** — `--dry-run` plans the full matrix and writes nothing.
- **Identity-separation precheck** — if two profiles don't resolve to distinct identities, the scan aborts *before* any mutation, so you never pollute a single account's data.
- **Automatic cleanup** — test resources it creates are deleted at the end, even on interruption; anything it couldn't clean is reported for manual removal.
- **Evidence redaction** — sensitive values in captured evidence are redacted in the report output.
- **Unknown-effect tools are left alone** unless you explicitly opt in with `--probe-unknown`.

## Install

```bash
go install github.com/Zwony/mcphound/cmd/mcphound@latest
```

Or build from source:

```bash
git clone https://github.com/Zwony/mcphound
cd mcphound
go build ./cmd/mcphound
```

Requires Go 1.26+.

## Usage

> Want to see it find a real bug first? [`DEMO.md`](DEMO.md) runs `mcphound` against a bundled vulnerable MCP server (no external target, no Docker) and shows it confirming a live BOLA/IDOR leak.

Minimum of **two** identity profiles is required.

```bash
# Safe dry run first — plan the whole matrix, touch nothing
mcphound scan \
  --auth profiles.yaml \
  --scope https://mcp.example.com/mcp \
  --dry-run

# Read-only live scan
mcphound scan \
  --auth profiles.yaml \
  --scope https://mcp.example.com/mcp

# Full scan including write-based ownership discovery, machine-readable output
mcphound scan \
  --auth profiles.yaml \
  --scope https://mcp.example.com/mcp \
  --allow-write \
  --yes \
  --output sarif > findings.sarif
```

### Flags

| Flag | Default | Description |
|---|---|---|
| `--auth` | *(required)* | Path to the auth profiles YAML. |
| `--scope` | *(required)* | Comma-separated allowlist of MCP URLs. |
| `--allow-write` | `false` | Allow creating test resources (for ownership discovery). |
| `--allow-delete` | `false` | Allow deleting test resources. |
| `--probe-unknown` | `false` | Probe tools whose effect can't be classified (may have side effects). |
| `--yes` | `false` | Skip confirmation prompts. |
| `--dry-run` | `false` | Plan only; perform no writes. |
| `--rate` | `5` | Max requests per second. |
| `--owner-field` | `owner_id,user_id,userId,owner` | Owner field name to look for (repeatable). |
| `--overlap-threshold` | `0.5` | Content-overlap threshold for the diff-based leak heuristic. |
| `--output` | `terminal` | Output format: `terminal` \| `json` \| `sarif` \| `markdown`. |

### Auth profiles

Each profile is one identity. See [`examples/profiles.example.yaml`](examples/profiles.example.yaml) for a documented template.

```yaml
profiles:
  - name: alice
    url: https://mcp.example.com/mcp
    headers:
      Authorization: "Bearer alice-token"
    identityTool: whoami        # a tool that returns the caller's identity
    identityField: user_id      # the field in its result that is the identity
  - name: bob
    url: https://mcp.example.com/mcp
    headers:
      Authorization: "Bearer bob-token"
    identityTool: whoami
    identityField: user_id
  - name: admin
    url: https://mcp.example.com/mcp
    headers:
      Authorization: "Bearer admin-token"
    identityTool: whoami
    identityField: user_id
    privileged: true            # marks this identity as the high-privilege baseline for BFLA
```

Profiles may also authenticate via a login tool (`loginTool` + `loginArgs`) instead of static headers.

## Continuous scanning (GitHub Action)

Run `mcphound` in CI and send the results to GitHub code scanning:

```yaml
jobs:
  mcp-authz:
    runs-on: ubuntu-latest
    permissions:
      security-events: write   # required to upload SARIF
    steps:
      - uses: actions/checkout@v5
      - uses: Zwony/mcphound@v0.1.0-beta.1
        with:
          auth: .mcphound/profiles.yaml
          scope: https://mcp.example.com/mcp
          owner-field: owner_id
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: mcphound.sarif
```

The action installs `mcphound` with `go install`, runs a scan, and writes `mcphound.sarif` by default (format and path are configurable via `output` / `output-file`). Store identity tokens as repository **secrets** and reference them from your profiles file — never commit real credentials.

---

## Comparison

`mcphound` occupies a specific niche: **dynamic, multi-identity authorization testing for MCP**. One tool overlaps closely; the rest solve adjacent problems.

| | **mcphound** | [stranger-test](https://github.com/strangertest-labs/stranger-test) | [Snyk Agent Scan](https://github.com/invariantlabs-ai/mcp-scan) *(ex-mcp-scan)* | [trustmcp](https://github.com/v0idw4lker/trustmcp) | Burp *Autorize* / API BOLA scanners |
|---|:---:|:---:|:---:|:---:|:---:|
| **Protocol** | MCP (native) | MCP + LangGraph | MCP (native) | MCP (stdio/HTTP) | HTTP / REST |
| **BOLA / IDOR detection** | ✅ dynamic | ✅ dynamic | ⚠️ not the focus | ❌ (auth-posture only) | ✅ (manual-assisted) |
| **BFLA detection** | ✅ | ❌ | ❌ | ❌ | ✅ (manual-assisted) |
| **Multi-identity reasoning** | ✅ N identities + ownership model | ⚠️ 2 (A / B) | ❌ | ❌ | ✅ 2 identities |
| **Ownership auto-discovery** | ✅ (create / owner-field / diff) | ❌ (you supply tokens + markers) | ❌ | ❌ | ❌ |
| **Automated confirmation** | ✅ owner-data match | ✅ marker-based | — | ❌ (heuristic prior) | ❌ (human verifies) |
| **Prompt-injection / tool-poisoning** | ❌ (out of scope) | ❌ | ✅ (its focus) | ⚠️ SAST + fuzzing | ❌ |
| **Fail-safe scope + cleanup** | ✅ | ✅ (read-only scan; `confirm` writes markers) | ✅ (static / proxy, low risk) | ⚠️ fuzzing may have side effects | manual |
| **Output** | terminal / JSON / SARIF / Markdown | terminal / JSON / SARIF | JSON | console / JSON / SARIF | UI / dashboards |
| **Automatable / CI-friendly** | ✅ CLI + SARIF | ✅ CLI + GH Action | ✅ | ✅ `--fail-on` + GH Action | ⚠️ |
| **License** | Apache-2.0 | Apache-2.0 | *(see project)* | MIT | commercial / varies |

**Short version:** the closest peer is **stranger-test**, which also does dynamic cross-identity authorization testing for MCP. `mcphound` differs by reasoning across **N** identities rather than two, **auto-discovering** resource ownership (create / owner-field / content-diff), **confirming** leaks against the owner's real data, and covering **BFLA** as well as BOLA. **Snyk Agent Scan** (formerly Invariant mcp-scan) and **trustmcp** target adjacent layers — tool-poisoning / prompt-injection and auth-posture / SAST respectively — while the HTTP-API scanners (Burp Autorize, Akto) don't speak MCP at all. Use them together, not instead.

> Feature claims about third-party tools reflect their documented focus at the time of writing and may change — verify against each project's current docs.

---

## Legal notice — authorized use only

`mcphound` is a dual-use security testing tool. This notice runs **both ways**: it limits the author's liability, *and* it binds you, the operator.

**Your obligations as an operator.** You may run `mcphound` **only** against MCP servers that you own or for which you hold **explicit, written authorization** to perform security testing. Scanning sends real, active requests — including, with the relevant flags enabled, requests that create and delete data. Running it against systems you do not own or are not authorized to test may be **illegal** under computer-misuse and unauthorized-access laws (for example the U.S. Computer Fraud and Abuse Act, the UK Computer Misuse Act, the EU directive on attacks against information systems, and comparable statutes elsewhere), and may breach the target's terms of service. You are solely responsible for obtaining authorization and for complying with all applicable laws and contracts.

**Author's disclaimer.** `mcphound` is provided **"as is", without warranty of any kind**, express or implied, including but not limited to warranties of merchantability, fitness for a particular purpose, and non-infringement. To the maximum extent permitted by law, the authors and contributors accept **no liability** for any claim, damage, data loss, service disruption, or other harm arising from the use or misuse of this software, whether or not advised of the possibility of such harm. The authors do not endorse and are not responsible for any unlawful or unauthorized use.

By downloading, building, or running `mcphound`, you acknowledge that you have read and agree to this notice.

## Reporting vulnerabilities

Found a security issue *in mcphound itself*? See [SECURITY.md](SECURITY.md).

## License

See [LICENSE](LICENSE). (Apache-2.0 is recommended for a security tool — explicit patent grant and an unambiguous no-warranty clause; add a `LICENSE` file before your first public release.)
