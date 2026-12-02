# Azure Secure Foundation Quick Scan (sfscan)

[Français](README.fr.md) | [All checks](CHECKS.md) | [Sample report](samples/sfscan-report-contoso-en.html) | [Usage metrics](metrics/DASHBOARD.md)

**A read-only Azure posture scanner that answers one question in two minutes:
"What are the most critical things I need to fix in my Azure environment, and where?"**

Run one line in Azure Cloud Shell. sfscan reads every subscription you can see through
Azure Resource Graph, scores your security and governance foundation, and downloads:

1. A polished, self-contained **HTML dashboard** (works offline, EN/FR, light/dark, prints to a clean PDF).
2. A **CSV of every finding**, ready for Excel or Power BI.

![Sample report](docs/screenshot.png)

*Sample generated from fictional Contoso data. No real tenant data is stored in this repository.*

---

## Run it

Open [Azure Cloud Shell](https://shell.azure.com) (Bash or PowerShell) and paste:

```bash
curl -sSL https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py | python3 -
```

French report, scoped to one management group:

```bash
curl -sSL https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py | python3 - --lang fr --mg <managementGroupId>
```

Fallback URL (same file, served from the release tag):

```bash
curl -sSL https://raw.githubusercontent.com/babson44/azure-secure-foundation-scan/v1.0.0/sfscan.py | python3 -
```

When the scan ends, Cloud Shell downloads the HTML report and the findings CSV to your browser.
If your browser blocks the download, use **Manage files > Download** and enter the path printed
at the end of the scan.

**Outside Cloud Shell** (Windows, macOS, Linux): you need Python 3.8+ and the Azure CLI, signed in
with `az login`. Download `sfscan.py` and run `python3 sfscan.py` (or `python sfscan.py` on Windows).
The report opens in your default browser.

### Options

| Option | What it does |
|---|---|
| `--subscriptions id1,id2` | Scan only these subscriptions. |
| `--mg <managementGroupId>` | Scan every subscription under this management group. |
| `--lang en\|fr` | Report and CSV language. Default `en`. The HTML also has a live EN/FR toggle. |
| `--out <dir>` | Output folder. Default `~/clouddrive/sfscan/` if it exists (persists in Cloud Shell), else `~/sfscan/`. |
| `--redact` | Masks resource names, IDs, IPs, tenant and account so the report can be shared safely. |
| `--no-download` | Do not download (Cloud Shell) or open (elsewhere) the report. |
| `--skip <category,...>` | Skip categories: `defender, policy, network, resilience, lifecycle, cost, identity, advisor`. |
| `--max-findings-per-check N` | Findings per check embedded in the HTML. Default 500. See note below. |
| `--required-tags owner,environment,costcenter` | Tags that every resource group should carry. |
| `--debug` | Verbose diagnostics on stderr. |
| `--version`, `--help` | Version and help. |

`--max-findings-per-check` only limits the rows embedded in the HTML so very large tenants still get a fast,
light report. The CSV, the raw JSON, all counts and all scores always use every finding.

---

## What it checks

44 checks across 7 categories, plus Azure Advisor High-impact Security and Reliability recommendations
(deduplicated). Full list with severities, queries and Microsoft Learn links: **[CHECKS.md](CHECKS.md)**.

| # | Category | Examples |
|---|---|---|
| 1 | Defender for Cloud coverage | Plans on Free tier, secure score, unhealthy recommendations, resources with no plan |
| 2 | Policy and governance | Microsoft cloud security benchmark and NIST SP 800-53 Rev. 5 assignments, DoNotEnforce, top non-compliant policies, missing tags |
| 3 | Network exposure | NSGs open to the internet on 22/3389/445/1433/..., public IPs on VM NICs, subnets with no NSG, public PaaS endpoints, Bastion paid for but unused |
| 4 | Resilience | VMs without Azure Backup, vault soft delete and immutability, no Service Health alert, production VMs with no zone or availability set |
| 5 | Lifecycle and end of support | Windows Server 2012/2012 R2/2016, SQL Server 2014/2016, retiring VM sizes, Advisor retirement notices |
| 6 | Cost waste and orphans | Unattached disks, unused public IPs, orphaned NICs, stopped but not deallocated VMs, old snapshots, empty plans and resource groups, Advisor savings |
| 7 | Identity and access (light) | More than 3 direct Owners, Owner or Contributor at management group or root scope, service principals with Owner |

### What it does not do

- It does **not change anything**. No create, update, delete, assign, register or enable. Ever.
- It is a point-in-time, configuration-based scan, **not a full security audit or penetration test**.
- It reads the Azure control plane only. It does not log in to VMs, read data in storage or databases,
  or inspect traffic.
- It does not read Microsoft Entra ID (Microsoft Graph). Checks that need it, such as telling guest users
  apart, are listed as **Not assessed** with the reason.

---

## Permissions

| Role | Needed? | Why |
|---|---|---|
| **Reader** on the subscriptions or management group | Required | Reads resources, policy, role assignments and Advisor through Resource Graph. |
| **Security Reader** | Optional | Lets Defender for Cloud data show up when Reader alone does not return it. |

If a check cannot run (missing permission, provider not registered, data not returned), sfscan marks it
**Not assessed** with the reason, keeps going, and lists it in the report. One failed check never stops the scan.

---

## Privacy and safety

- **Read-only by construction.** Every Azure call goes through a single `run_az()` wrapper with an allowlist:
  `az account show`, `az rest --method get` on Azure Resource Manager, and
  `az rest --method post` **only** to the Resource Graph query endpoint (a query is a POST, but it reads).
  Anything else raises an error. A unit test fails the build if the source contains any write verb.
- **No data leaves your tenant.** No telemetry, no analytics, no calls to anything other than Azure Resource
  Manager and Resource Graph through your own `az` session.
- **No CDN.** The HTML embeds all CSS, JavaScript and charts inline. It works offline. The only links in it
  point to learn.microsoft.com.
- **Standard library only.** `sfscan.py` is one file that uses the Python standard library. It never reads stdin,
  so it is safe to pipe from `curl`.
- **No extensions installed.** sfscan calls Resource Graph through `az rest` instead of `az graph query`. That
  avoids installing the `resource-graph` extension and avoids command-line length limits when passing up to
  1,000 subscription IDs per query.
- **Shareable.** Use `--redact` to mask names, IDs and IPs before sending a report outside your team.

### Verify the file before you run it

Every release attaches `sfscan.py` and `sfscan.py.sha256`. To check your copy:

```bash
curl -sSLO https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py
curl -sSLO https://github.com/babson44/azure-secure-foundation-scan/releases/download/v1.0.0/sfscan.py.sha256
sha256sum -c sfscan.py.sha256
python3 sfscan.py
```

| Release | SHA256 of `sfscan.py` |
|---|---|
| v1.0.0 | `d97b6df018ab024bedf75c7b51f72e60f06b4ec6d75dd6891395490785038bc2` |

---

## The report

- **Header**: tenant, scan time, scope, subscriptions, resources, duration, version, read-only badge, EN/FR and light/dark toggles.
- **Hero**: animated posture gauge plus KPI cards (Critical, High, Defender coverage, unprotected VMs,
  internet-exposed management ports, end-of-support servers, estimated annual waste).
- **Fix these first**: the top 10 fixes. Identical findings are grouped into one fix that says
  "affects N resources in M subscriptions".
- **Category tiles** with score rings. Click a tile to filter the findings table.
- **Charts** in pure SVG: severity donut, findings by category, subscription by category heatmap, Defender plan coverage.
- **Findings explorer**: search, sort, filter, expandable rows, pager, and **Download CSV** of the current filtered view.
- **Subscription view**, **Not assessed** list, and a footer with methodology, scoring and permissions.
- **Print / PDF** gives a clean 2 to 4 page executive version.

### Output files

| File | Contents |
|---|---|
| `sfscan-report-<tenant>-<yyyyMMdd-HHmm>.html` | The dashboard. |
| `sfscan-findings-<tenant>-<yyyyMMdd-HHmm>.csv` | One row per finding (UTF-8 with BOM so accents open correctly in Excel). |
| `sfscan-summary-<tenant>-<yyyyMMdd-HHmm>.csv` | Scores and counts per subscription and category. |
| `sfscan-raw-<tenant>-<yyyyMMdd-HHmm>.json` | Everything, for Power BI or your own tooling. |

Findings CSV columns: `ScanDate, TenantId, SubscriptionName, SubscriptionId, ResourceGroup, ResourceName,
ResourceType, Location, Category, CheckId, Severity, Title, Detail, Remediation, Effort, LearnUrl, Source, Tags`.

---

## How the score works

Severity weights: Critical 10, High 5, Medium 2, Low 0.5, Info 0.

For each assessed check:

- `s*` is the most severe finding (Info ignored), `A` the number of resources affected, `R` the resources in scope.
- `penalty = min(3 x w(s*), w(s*) x (1 + 20 x A / R))`
- `cap = 3 x w(worse of the check's declared severity and s*)`

`score = round(100 x (1 - sum(penalty) / sum(cap)))`, from 0 to 100. Category scores use the same formula
over the checks in that category. Checks that are Not assessed are left out of both sums.

The per-check cap means one noisy check cannot zero the score, and dividing by resources in scope keeps large
and small tenants comparable. 75 and above is green, 50 to 74 amber, below 50 red.

**Top 10 fixes** are ranked by severity, then blast radius (resources affected), then effort (quick wins first).

---

## Performance

- One tenant-wide Resource Graph query per check, not a loop over subscriptions.
- Pages of 1,000 rows with skip tokens, subscriptions in batches of 1,000.
- Retries 429 and 5xx with exponential backoff and jitter, with per-query timeouts.
- Up to 4 checks in parallel.
- Live progress: step counters, spinner, progress bar, ETA, and a heartbeat at least every 15 seconds.
  Ctrl+C stops cleanly and keeps partial results.

Target: under 3 minutes for 50 subscriptions and 20,000 resources.

---

## FAQ

**Does it change anything in my environment?**
No. It only reads. See [Privacy and safety](#privacy-and-safety).

**Does it send my data anywhere?**
No. Output files stay in your Cloud Shell storage or local folder.

**Why is a check "Not assessed"?**
The data was not available to your account (permission, provider not registered, or the service returned
nothing). The report shows the exact reason. For example, some tenants return no Defender plan data through
Resource Graph; sfscan then reports the plan status as Not assessed rather than guessing that plans are off.

**Why is my number of findings different from Defender for Cloud?**
sfscan groups each Defender recommendation per subscription, and rolls per-package container image
vulnerabilities up to one finding per registry, so the report stays readable.

**Can I scan only some subscriptions?**
Yes: `--subscriptions id1,id2` or `--mg <managementGroupId>`.

---

## Usage metrics

Daily snapshots of this repo's GitHub traffic (views, clones, release downloads) are kept in
[`metrics/`](metrics/README.md), with a summary in [`metrics/DASHBOARD.md`](metrics/DASHBOARD.md).
These are the numbers GitHub already collects for repository owners. Nothing is collected from people who run the scan.

---

## Development

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
ruff check .
pytest
python tools/gen_checks_md.py --check   # CHECKS.md matches the registry
python tools/build_samples.py           # rebuild samples/ from the Contoso fixture
```

- Add a check: add an entry to the `CHECKS` registry in `sfscan.py`, a `@builder` function, fixture rows in
  `tools/gen_contoso_fixture.py`, and an expected count in `tests/test_checks.py`. Then regenerate `CHECKS.md`.
- `tools/validate_kql.py` runs every query with `| take 1` against your own tenant (read-only) to confirm
  Resource Graph accepts it.
- Releases: push a tag `vX.Y.Z`. The release workflow attaches `sfscan.py` and `sfscan.py.sha256`.

## License

[MIT](LICENSE). Not an official Microsoft product. Provided as is, without warranty.
