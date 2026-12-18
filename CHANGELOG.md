# Changelog — gseer (core)

## v0.4.4 — CI/release version locks derived from version.go (2026-12-18)

### Fixed
- The v0.4.3 GitHub runs exposed two stale hardcoded release numbers that
  never got bumped with the code: `release.yml` refused to publish tag
  v0.4.3 ("does not match locked binary version 0.4.2" — the Tag↔version
  binding, asset names and smoke greps were all hardcoded to the v0.4.2
  era), and `ci.yml`'s version smoke test still grepped for `gseer 0.4.0`.
- Both workflows now derive the expected version from
  `internal/version/version.go` at run time (fail-closed if derivation
  fails): the tag↔version binding still refuses mismatched tags, binary
  names, smoke tests and the asset-set assertion all follow the source of
  truth. A future version bump can no longer break CI or release — the
  lesson of this incident is encoded in the workflow itself.
- No product behavior changes: binary output, exit codes, query language
  and setup behavior are identical to v0.4.3 (suites re-verified 9/9 +
  race 9/9; the new derivation logic is exercised verbatim in the local
  CI-simulation evidence).

## v0.4.3 — bare setup: the flagless install journey (2026-12-17)

### Added
- `gseer setup` with no arguments now completes the owner-specified user
  journey install → setup → ready on a fresh machine: with no `--pack` and
  no configured source it targets the canonical living-dataset release URL
  (`gseer-dataset` releases/latest/download/pack.tar.gz) through the same
  https-only fetch policy — full verification before anything touches
  storage, URL recorded as `update.source` for `gseer update`. Precedence:
  explicit `--pack` > configured `update.source` > canonical URL (pinned by
  `TestResolvePackSourcePrecedence` / `TestDefaultDatasetURLPin`). If the
  first dataset release does not exist yet, the fetch error explains the
  one-time 'Dataset update' workflow step.

### Compatibility
- No exit-code or query-language changes; existing configs (`update.source`
  set) behave exactly as v0.4.2 — the default only fills the previously
  fatal "no dataset pack provided" path.

## v0.4.2 — setup from URL (the one-command install path) (2026-12-16)

### Added
- `gseer setup --pack https://...` now works: remote packs are fetched
  through the updater's fetch policy (https-only, size-capped 2 GiB,
  S2-15 https-only redirects), fully verified before anything touches
  storage, and the URL — not a temp file — is recorded as `update.source`,
  so periodic `gseer update` re-fetches the same source. Install is now:
  download binary → `gseer setup --pack <URL>` → `gseer search`.

### Fixed
- Latent fetch bug caught by the new fetch tests: the download temp file
  was closed BEFORE the copy, so every https pack fetch failed with
  "file already closed" (the URL path had no test coverage before — now
  it does: valid pack, non-200, plaintext refusal, corrupt pack,
  config-source path, setup-from-URL end-to-end).

## v0.4.1 — tld query field (2026-12-16)

### Added
- `tld=` query field (additive, both syntaxes): exact match over the
  latest-attrs `tld`; a leading dot is accepted (`tld=.id` == `tld=id`).
  Verified live over the 100,000-domain majestic-million dataset
  (`tld=id` → 229, `tld=de` → 3,104 at ~0.1 s). Unknown `field=value`
  tokens still fall through to bare terms (B-P7 contract unchanged).

## Unreleased — P2-0 B-P7 search-intelligence restoration (2026-12-16)

### Added
- Fingerprint query fields `app=`, `product=`, `product_version=`/`version=`
  (semver prefix), `protocol=`, `hostname=` (domain alias) and the explicit
  `status=active|inactive|stale` filter — both syntaxes (`field value` and
  `field=value`); unknown `field=value` tokens stay free text (injection
  evidence honored).
- Fingerprint-first `app=` matching: exact latest-attr match with the
  service-name fallback (off under `--exact`), fully wrapped disjunctions.
- Schema migration 004: three expression indexes over the reserved
  fingerprint attr keys (additive, rebuildable; level 3 → 4 upgrade tested
  data-preserving).
- `gseer version` / `gseer v` subcommands and `gseer dataset --update`
  (same atomic updater as `gseer update`).

### Changed
- The 2026-12-07 contract pin that rejected the `version` subcommand is
  reversed (owner-approved spec §4.1; shipped in the R3 binary) — the pin
  tests evolved with it.
- Toolchain pinned to Go 1.27.5 (GO-2026-7052/7051/7049/7038).

## v0.4.0 — 2026-12-10

Release of the v2-phase1 line: manifest v3 entitlement contract, dataset
source classes, persistent query indexes, and the HTTP daemon — hardened by
the D-P2 security remediation round.

### Added
- Manifest v3 entitlement loader; acceptance of `distribution=internal` v3
  packs via a fail-closed marker check (e680fc3, 1f5ddae).
- `asn:` / `prefix:` query fields backed by migration 003 accelerators
  (`ip_asn`, `prefix_announce`) (e680fc3).
- Persistent CIDR containment index (P2-2a, 57d39d6).
- ANALYZE-after-ingest plus binary prefix index format (P2-2b, 8e461f2).
- HTTP daemon mode `gseer serve` with the home database as the query backend
  (P2-3a, 4b007bf); live dataset re-open on SIGHUP without restart
  (P2-4c, 8732f7c).
- Pack v2 loader with `source_class` migration 002 and dynamic doctor check
  levels (7ce0c3b).
- CI workflow (ef67cfb); staticcheck clean (4f9b6cc).

### Security
- HTTPS-only redirect policy shared by the pack updater (S2-15) and the
  doctor connectivity check (S2-17) via `internal/httpsredirect` (cf48b5f).
- Fail-closed tar extraction: entries exceeding the size cap are refused by
  a probe read instead of silently truncated (S2-16, cf48b5f).

### Fixed
- Query-syntax filters no longer wiped by flag defaults (ISS-021, de45945).
- Locked version contract: removed the `version` subcommand alias
  (owner acceptance gate 3, 6265ac7).

### Compatibility
- v1 pack contract loader retained and regression-tested (A-2 parity).
