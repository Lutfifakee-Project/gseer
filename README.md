# GSEER Core

GSEER Core is the search product of the GSEER asset-intelligence system: a
single static binary that installs a verified dataset pack, answers asset
intelligence queries (IP addresses, CIDR blocks, domains, protocol services)
with full provenance, and updates the dataset atomically with rollback.

- **Product:** GSEER Core
- **Version:** 0.4.3
- **Dataset contract:** `gseer.dataset-manifest/v1` (produced by GSEER Dataset v1.2.2)
- **License:** MIT (code) — dataset licenses are carried inside each pack

## Quickstart — install → setup → siap digunakan (v0.4.3)

The dataset itself is a living product: the gseer-dataset repo rebuilds it
on GitHub Actions every 6 hours and publishes it as a release asset, so a
fresh install always starts from the newest data:

```bash
# Go users — install straight from the module, then two commands, no flags:
go install -v github.com/Lutfifakee-Project/gseer/cmd/gseer@latest
gseer setup          # no --pack needed: canonical living-dataset URL
gseer doctor         # → HEALTHY
gseer search 'app=wordpress'

# one command without Go (downloads the right binary, runs setup, verifies):
curl -fsSL https://raw.githubusercontent.com/Lutfifakee-Project/gseer/main/scripts/bootstrap.sh | sh
# (or clone the repo and run: sh scripts/bootstrap.sh)

# manual, if you prefer explicit steps:
#  1. download gseer-<ver>-<os>-<arch> from https://github.com/Lutfifakee-Project/gseer/releases/latest
#  2. gseer setup            (bare = canonical dataset URL; or --pack <file|URL>)
#  3. gseer search 'tld=id'
```

`gseer setup` (bare, fresh machine) fetches the canonical dataset URL; an
explicit `--pack <https URL>` overrides it. Downloads go through the
https-only fetch policy, are verified fully before touching storage, and the
URL is recorded as `update.source` — so `gseer update` re-fetches the same
source anytime and stays fresh. Packs are also available as
`pack-lite.tar.gz` (top-100k domains) for low-bandwidth installs.

## Search-intelligence query language (B-P7)

Fingerprint evidence recorded on assets (the dataset producer's reserved
attr keys `app` / `product` / `product_version` / `version` / `protocol`)
is searchable through dedicated fields, in both the space syntax and the
`field=value` syntax:

```
gseer search 'app=wordpress'          # fingerprint-first (service-name fallback unless --exact)
gseer search 'product=nginx'          # strict product fingerprint
gseer search 'version=6.4'            # semver prefix (matches 6.4.2)
gseer search 'protocol=https'         # attrs + service-port accelerator
gseer search 'hostname=example.com'   # domain alias
gseer search 'status=active'          # active | inactive | stale
```

Unknown fields carrying `=` stay honest free text (`total=0` is a bare
token, never a failed field query). The `gseer dataset --update` command
runs the same atomic pack updater as `gseer update`.

## Workflow

```
INSTALL → VERIFY VERSION → SETUP → DOCTOR → SEARCH → UPDATE
```

```
$ gseer -v
$ gseer setup --pack /path/to/gseer-dataset-pack-v1.1.0-public.tar.gz
$ gseer doctor
$ gseer search 'port 443'
$ gseer update            # from the configured source; atomic + recoverable
```

## Public commands

| Command | Purpose |
|---|---|
| `gseer -h` / `gseer help` | usage |
| `gseer -v` / `gseer --version` | product version (flag surface only — there is **no** `version` subcommand; `gseer version` is rejected with exit 2) |
| `gseer setup` | initial configuration, storage preparation, migrations, dataset initialization, readiness report |
| `gseer search 'QUERY'` | search the accepted dataset |
| `gseer doctor` | installation, config, storage, dataset integrity, index readiness, freshness, source connectivity, update readiness |
| `gseer update` | atomic incremental dataset update with journal, recovery and rollback |

Internal implementation commands (collect, index, scan, host, serve, …) are
deliberately **not** public features of this product.

## Query language

```
ip 192.0.2.1             exact IP
cidr 192.0.2.0/24        exact CIDR block
net 192.0.2.25           CIDR blocks containing the address
domain example.com       exact domain
domain *.example.com     base + all subdomains
domain ~pattern          substring match on domains
port 443                 services on port 443
service https            services by name (substring unless --exact)
<value>                  smart match: exact value / domain suffix / service name
type:ip source:name country:US   filters (also available as flags)
```

Pagination is `--limit/--offset` with stable ordering (`type, value`) — the
same database plus the same query always returns the same result order.
`--json` emits machine-readable output including provenance, dataset
snapshot id and freshness. `--history` returns the observation history of
the matched assets (optionally bounded by `--after/--before`, RFC3339).

## Storage and data integrity

- Storage is a single SQLite database (`$GSEER_HOME/data/gseer.db`, WAL mode).
- Observations are **append-only** (`INSERT OR IGNORE` on the observation
  key): updating a dataset never erases history.
- The asset projection is upserted with first/last seen and an `active`
  flag: assets unseen in the latest snapshot become **stale** (reported as
  such) and are retained — normal updates never delete unseen assets.
- Updates ingest a fully verified pack into a staging database file and
  swap it in with `rename(2)`; a journal records progress so an interrupted
  update is completed or discarded on the next run; the previous database
  is kept and restorable with `gseer update --rollback`.
- A failed update never leaves a partially applied dataset: the previous
  valid database remains in place.

## Build

```
make build    # CGO_ENABLED=0 static binary, version+commit embedded
make test     # go test ./...
make vet
```

Cross-compilation targets (linux/darwin/windows) are in the Makefile.

## Configuration

`$GSEER_HOME/config.toml` (default home `~/.gseer`, override with the
`GSEER_HOME` environment variable). `setup --pack PATH` records the pack
location as `update.source`; it accepts a pack directory, a
`.pack.tar.gz` archive, or an `https://` URL serving one.
