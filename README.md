<h1 align="center">npc-fingerprint</h1>

<p align="center"><b>One command for web reconnaissance: fingerprint the stack, match CVEs with exploit data, mine the site's own JavaScript, and get the next Nuclei command.</b><br>
Runs in your terminal. Free. No API keys. No root.</p>

<p align="center">
  <img alt="license" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue">
  <img alt="python" src="https://img.shields.io/badge/python-3.11%2B-blue">
  <img alt="api keys" src="https://img.shields.io/badge/API%20keys-none-brightgreen">
  <img alt="root" src="https://img.shields.io/badge/root-not%20needed-brightgreen">
</p>

```bash
npc-fingerprint -u https://target.example
```

npc-fingerprint is built for the first look at an in-scope web target during a bug bounty or penetration test. It answers, in one pass and with evidence for every claim:

- **What is this built on?** Technologies and versions, from headers, cookies, scripts, the rendered DOM and JavaScript globals.
- **Is any of it known-vulnerable?** CVEs for the detected versions, ranked by real-world exploitation (CISA KEV, Exploit-DB, EPSS), with fixed versions.
- **What does the site's own code reveal?** Endpoints, API schemas, internal and staging hostnames, cloud-storage references, and exposed secrets (redacted).
- **Which of those endpoints are real?** One read-only request each to see what is live, what needs authentication, and what is a stale reference.
- **What should I run next?** Ready-to-paste Nuclei commands with the exact CVE template IDs and validated tags.

Everything it does is read-only. It never exploits, brute-forces, guesses paths, or tests credentials. See [What it will and will not do](#what-it-will-and-will-not-do).

---

## Contents

- [Install](#install)
- [Quick start](#quick-start)
- [What a scan does](#what-a-scan-does)
- [Reading the report](#reading-the-report)
- [Usage](#usage)
- [Output formats and automation](#output-formats-and-automation)
- [Where the vulnerability data comes from](#where-the-vulnerability-data-comes-from)
- [What it will and will not do](#what-it-will-and-will-not-do)
- [Limitations](#limitations)
- [Development](#development)
- [Licence and data](#licence-and-data)
- [Legal notice](#legal-notice)

---

## Install

You need **Python 3.11 or newer** (Kali, Parrot, and recent Debian/Ubuntu ship it). Everything installs at user level; nothing needs `sudo`.

### Recommended: the installer

```bash
git clone https://github.com/custom-npc/npc-fingerprint.git
cd npc-fingerprint
./install.sh
```

`install.sh` picks the best method available:

1. **pipx** if installed (the Kali default for Python tools),
2. otherwise **uv**,
3. otherwise a private virtualenv in `~/.local/share/npc-fingerprint`, linked into `~/.local/bin`.

It then runs `npc-fingerprint setup`, which (still at user level):

- makes sure a Chromium is available for JavaScript rendering. A system Chromium is used if present; otherwise Playwright's build is downloaded into `~/.cache` (about 150 MB, once);
- downloads the databases from public, keyless sources: technology fingerprints, favicon hashes, JavaScript library advisories, NVD CVE applicability data, CISA KEV, FIRST EPSS, Exploit-DB and the Nuclei template index.

The first setup downloads a few hundred MB (mostly NVD feeds). Later runs fetch only what changed.

Installer options:

```bash
./install.sh --no-setup     # install only, run `npc-fingerprint setup` later
./install.sh --dry-run      # print what would happen
./install.sh --uninstall    # remove it (downloaded data in ~/.local/share/npc-fingerprint is kept)
```

If `~/.local/bin` is not on your `PATH`, the installer prints the one line to add to your shell profile.

### Manual install

Any of these work, followed by `npc-fingerprint setup`:

```bash
pipx install git+https://github.com/custom-npc/npc-fingerprint.git
```

```bash
uv tool install git+https://github.com/custom-npc/npc-fingerprint.git
```

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install .
```

### Check the installation

```bash
npc-fingerprint setup --check
```

This lists what is installed and how fresh each database is.

**No Chromium?** If Chromium cannot start (for example, missing system libraries on a minimal server), the tool says so and keeps working in static mode (`--no-browser`). You lose JavaScript-rendered detection but everything else still runs.

---

## Quick start

```bash
# full scan with live progress, then the report
npc-fingerprint -u https://target.example

# show the evidence behind every claim
npc-fingerprint -u https://target.example -v

# just the one-screen summary card
npc-fingerprint -u https://target.example --summary

# many targets from a file (one per line, # comments allowed)
npc-fingerprint -f scope.txt --json > results.json

# authenticated, low-privilege session
npc-fingerprint -u https://app.target.example --cookie "session=..." --header "Authorization: Bearer ..."
```

A bare host (`target.example`) tries `https://` first, then falls back to `http://`.

---

## What a scan does

Each stage reports its progress live and degrades to a warning instead of failing the whole scan.

| Stage | What you get |
|---|---|
| **Load** | The page rendered in headless Chromium (or fetched statically with `--no-browser`), with the full network log. |
| **TLS** | Protocol version, ALPN (HTTP/2), certificate issuer, expiry and subject alternative names. |
| **Fingerprint** | Technologies and versions from the community Wappalyzer data ([enthec/webappanalyzer](https://github.com/enthec/webappanalyzer)), matched against headers, cookies, meta tags, script URLs, the rendered DOM and JavaScript globals. Every detection lists the signal it came from. Header-only claims are marked `claimed`, and contradictions mark a technology `disputed`. |
| **Favicon** | Shodan-compatible mmh3 hash and MD5, matched against known product favicons. |
| **Bundles** | Banner comments and source-map pointers in the site's JavaScript bundles (another source of library versions). |
| **JS recon** | Endpoints (including Next.js route manifests and lazy-loaded chunks), GraphQL and tRPC operation names, internal and staging hostnames, cloud-storage references, build-time environment variable names, interesting HTML comments, DOM and `postMessage` sinks, and **exposed secrets**, all from code the site already serves. Secrets are always redacted and never tested. |
| **Verify** | One read-only request per discovered endpoint (ranked and capped), plus the standard published discovery files: `robots.txt`, `sitemap.xml`, OpenID configuration, and OpenAPI/Swagger documents. Each endpoint is classified as live, auth-required, redirecting, or stale. Requests run concurrently. If bot protection blocks the plain HTTP client, the browser re-checks them. |
| **Active checks** | A handful of read-only requests: advertised HTTP methods, CORS reflection of an unknown origin, HTTP-to-HTTPS redirect, error-page version disclosure, accepted TLS versions, GraphQL introspection (only if the site's own code names a GraphQL endpoint), and npm dependency-confusion candidates (checked against the public npm registry, never the target). `--passive` turns off every check that touches the target. |
| **CVEs** | Detected versions matched to known CVEs, ranked by exploitation evidence (see below). |
| **Nuclei** | Exact CVE template IDs and validated technology tags, with ready-to-paste, rate-limited commands. **Suggested, never executed.** |

---

## Reading the report

The report opens with a summary card, then sections ordered by how actionable they are:

1. **Priority actions**: the most urgent items across every stage.
2. **Vulnerabilities (CVE)**: version-matched CVEs, exploited-in-the-wild first.
3. **JavaScript recon**: endpoints, secrets, hosts and the verification results.
4. **Technology stack**: what was detected, with confidence.
5. **JavaScript libraries and bundles**
6. **Active checks**
7. **Nuclei: suggested next step**
8. Edge and CDN attribution, TLS, security headers, cookies and third parties.

Excerpt from a scan of the local test fixture (ASCII mode, as printed when output is not a terminal):

```
-- JavaScript recon  ------------------------------------------------------------------
   What the site's own code reveals. Nothing is tested; secrets redacted.
   + Secrets: none found in 1 scripts and the page
   o Endpoints: 4 referenced: 1 admin, 3 api
     admin    /admin/panel
     api      /api/v2/orders
     api      /api/v1/users
   o /robots.txt: 2 Disallow rule(s)
   o /openapi.json: Fixture API (OpenAPI 3.0.3, 3 paths)
   o Endpoint verification: 5 checked, 3 confirmed live
     + /admin/panel  HTTP 403: exists, requires authentication
     + /api/v2/orders  HTTP 200: live
     + /api/v1/users  HTTP 200: live
     - /api/v1/legacy-report  HTTP 404: not found (a stale reference in the site's own ~
     - /api/v1/orders (shadow)  HTTP 404: not found (a stale reference in the site's ow~
```

A **shadow** endpoint is an older version of a path the site's own code uses (the code names `/api/v2/orders`, so `/api/v1/orders` is checked too). Old API versions are often left running with weaker controls.

### CVE ranking

Each CVE is placed in one tier, most urgent first:

| Tier | Meaning |
|---|---|
| **exploited** | Listed in CISA KEV: confirmed exploitation in the wild. |
| **weaponized** | Public exploit code exists (Exploit-DB). |
| **likely** | EPSS gives a meaningful probability of exploitation. |
| **severe** | High or critical CVSS, but no exploitation evidence yet. |
| **minor** | Everything else. |
| **suppressed** | The CVE's own data requires a platform the target is plainly not running (for example a Windows-only CVE on a Linux host). Shown separately with the reason, never silently dropped. |

Every match also carries a confidence level. A version seen only in a spoofable banner, a distribution build (which may have backported fixes), or an imprecise version string lowers it. Treat `medium` and `low` matches as leads to verify, not findings to report.

---

## Usage

```
npc-fingerprint [options] -u URL [-u URL ...]
npc-fingerprint [options] -f targets.txt
npc-fingerprint setup [--check]
npc-fingerprint db update | db status
```

`npcf` is installed as a short alias.

### Targets and scope

| Option | Description |
|---|---|
| `-u, --url URL` | Target URL or host. Repeatable. Positional URLs work too. |
| `-f, --file FILE` | One target per line; `#` comments allowed. |
| `--scope DOMAIN[,DOMAIN...]` | Extra domains, beyond the target's own registrable domain, that endpoint verification and active checks may contact. Anything else found in the site's code is reported but **never requested**. |

### Depth and speed

| Option | Description |
|---|---|
| `--no-browser` | Static HTML only. Much faster and needs no Chromium, but misses single-page apps, JavaScript globals and DOM rules. |
| `--passive` | Load the page only. No verification requests and no active checks against the target. |
| `--offline` | No network except the target: CVE data from local files and caches only. |
| `--skip LIST` | Skip stages: `favicon,bundle,recon,verify,active,vulns,nuclei,dns`. |
| `--no-dns` | Skip public DNS lookups (same as `--skip dns`). |
| `--timeout SEC` | Per-target time budget (default 20). |
| `--no-cache` | Ignore the favicon and OSV caches. |

### Authenticated scans

| Option | Description |
|---|---|
| `--cookie VALUE` | Raw `Cookie` header sent on every request. |
| `--header NAME:VALUE` | Extra header on every request. Repeatable, e.g. `--header "Authorization: Bearer ..."`. |

### Output

| Option | Description |
|---|---|
| `-v, --verbose` | Show the evidence chain behind every claim and every finding. |
| `--brief` | Only the card, priority actions, CVEs and Nuclei suggestions. |
| `--summary` | Only the one-screen card. |
| `--json` / `--output json` | Machine-readable report on stdout. |
| `--output sarif` | SARIF 2.1.0, for GitHub code scanning, DefectDojo and similar. |
| `--baseline FILE` / `--diff FILE` | Compare with a previous `--json` report and show what was added, removed or changed. |
| `-q, --quiet` | No progress output on stderr. |
| `--no-live` | Plain progress lines instead of the animated view (also `NPC_NO_ANIM=1`). |
| `--no-color`, `--ascii`, `--width COLS` | Terminal rendering controls. `NO_COLOR` is honoured. |

### Databases

| Command | Description |
|---|---|
| `npc-fingerprint setup` | First-time setup: Chromium plus all databases. |
| `npc-fingerprint setup --check` | What is installed and how fresh it is. |
| `npc-fingerprint db update` | Refresh the databases. `--only enthec,favicons,retire,nvd,enrich` limits it; `--since YEAR` sets the first NVD year (default 2010). |
| `npc-fingerprint db update --from-tar FILE` | Build the technology database from a local webappanalyzer tarball (air-gapped use). |
| `npc-fingerprint db status` | Database summary. |
| `--db-dir DIR` | Use a different database directory. Default: `~/.local/share/npc-fingerprint/data` on Linux, `~/Library/Application Support/npc-fingerprint/data` on macOS, `%LOCALAPPDATA%\npc-fingerprint\data` on Windows. Set `NPC_FINGERPRINT_HOME` to move data and caches together. |

Keep the databases fresh: the tool warns when the fingerprint data is more than 14 days old.

---

## Output formats and automation

Progress goes to **stderr**; the report goes to **stdout**, so piping is safe:

```bash
# JSON for your own tooling
npc-fingerprint -f scope.txt --json -q > results.json

# every confirmed-live endpoint discovered in the site's JavaScript
jq -r '.reports[].recon.reachability.items[] | select(.state=="confirmed") | "\(.status_code) \(.url)"' results.json

# technologies with versions
jq -r '.reports[].technologies[] | select(.version) | "\(.name) \(.version)"' results.json

# what changed since the last scan
npc-fingerprint -u https://target.example --json -q > today.json
npc-fingerprint -u https://target.example --diff yesterday.json
```

The exit code is `0` when every target was reachable, `1` if any target could not be loaded, `2` for usage errors and `130` when interrupted.

---

## Where the vulnerability data comes from

All sources are free and need no API key.

- **[OSV.dev](https://osv.dev)** for framework and library versions (npm, PyPI, Packagist, Maven, RubyGems, Go). Only a package name and version are sent, never the target. Answers are cached for 24 hours and survive outages.
- **NVD 2.0 JSON feeds** for server software and CMSs without a package ecosystem (nginx, Apache, PHP, WordPress, ...), stored in a compact local SQLite database.
- **[retire.js](https://github.com/RetireJS/retire.js)** advisories for client-side JavaScript libraries.
- **Enrichment:** [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS](https://www.first.org/epss/), [Exploit-DB](https://www.exploit-db.com/), and the [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) index.

NVD alone is no longer enough: many recent CVEs arrive without affected-product data. The tool counts those per product and tells you ("NVD has not analysed N recent CVEs that mention nginx") instead of silently reporting nothing.

The reasoning behind each data source and library choice is in [Docs/Research.md](Docs/Research.md).

---

## What it will and will not do

**It will:**

- load the target page as a browser would, and make a bounded number of extra read-only requests: `GET`, `HEAD` and `OPTIONS`, plus one `POST` carrying a read-only GraphQL introspection query (`{__schema{queryType{name}}}`) when the site's own code names a GraphQL endpoint;
- request only paths the site itself references, or a short fixed list of published discovery files;
- stay inside the target's registrable domain, plus anything you add with `--scope`;
- show secrets redacted to their first 4 and last 2 characters plus the length, so reports are safe to share.

**It will not:**

- exploit anything, brute-force, fuzz, or guess hidden paths;
- use, test or validate any credential it finds;
- enumerate subdomains;
- run Nuclei or any other tool for you (commands are printed as text);
- send its own follow-up requests into internal address space on behalf of a public page (so a hostile page cannot point it at `169.254.169.254`).

**What leaves your machine:** requests to the target; package names and versions to OSV; npm package names to the public npm registry; DNS lookups to your resolver; database downloads during `setup` and `db update`. Nothing else.

---

## Limitations

- Version matching cannot see backported fixes or custom builds. The confidence caveats are the mitigation, not a cure.
- Technologies detected without a version cannot be matched to CVEs; they are listed as not checked.
- OSV covers packaged software only; NVD has gaps for recent CVEs (counted and shown).
- Static mode (`--no-browser`) cannot see JavaScript globals, DOM rules or XHR hosts, and downloads at most 8 first-party scripts for recon.
- The secret scanner is pattern-based. High-confidence formats (cloud keys, tokens with fixed prefixes) are reliable; generic "hard-coded credential" hits are medium confidence by design.
- DOM and `postMessage` sinks are places worth a manual look, not proof of a vulnerability.
- TLS version probing depends on your local OpenSSL; versions it cannot try are reported as untested, never as a pass.
- The page's own subresources load exactly as they would in any browser.

---

## Development

```bash
git clone https://github.com/custom-npc/npc-fingerprint.git
cd npc-fingerprint
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

```bash
make test     # unit tests plus end-to-end scans of a local fixture site (127.0.0.1 only)
```

```bash
make lint     # ruff
```

Layout:

```
src/npc_fingerprint/
  cli.py          command line, setup and db subcommands
  scanner.py      runs the stages for each target
  fetch/          browser (Playwright) and static (niquests) page loading
  modules/        one file per stage: tech, tls, favicon, bundle, jsrecon, verify, active, ...
  vulns/          OSV, NVD, KEV/EPSS/Exploit-DB enrichment and CVE ranking
  db/             database download and loading
  render/         terminal report, live view, JSON and SARIF
  data/           bundled seed data and rule files
tests/            unittest suite and the local fixture site
Docs/Research.md  why each data source and library was chosen
```

---

## Licence and data

The code is GPL-3.0-or-later (see [LICENSE](LICENSE)). Downloaded data keeps its own licence: enthec/webappanalyzer (GPL-3.0), retire.js (Apache-2.0), the OWASP favicon database (CC BY 3.0), Exploit-DB (GPL-2.0 data), NVD/KEV/EPSS (public data), and nuclei-templates (check its repository before redistributing a built copy). Only small hand-written seed files are bundled.

## Legal notice

Use this tool only on systems you own or are explicitly authorised to test, and stay within the scope and rules of the program or engagement. It performs ordinary page loads and a small number of read-only requests, but you are responsible for complying with the law, terms of service and scope agreements. Provided without warranty.
