# Changelog

## [0.4.1]

### Security

- Builds with Go 1.26.12, which fixes five vulnerabilities in the Go standard
  library that 0.4.0 is affected by, among them GO-2026-6809 in `crypto/x509`.
  Nothing else changes. (#10)

## [0.4.0]

### Added

- Adds `membership.pubkeyField` (default `pubkey`), the content field a
  membership record keeps the member's key in, so records that name it `npub`
  grant access. (#9)

## [0.3.0]

### Added

- Adds an optional storage quota per top-level namespace (`quota.enabled`):
  a namespace at or over its quota gets no push in new passes, but keeps pull
  and delete. Usage comes from the registry's notifications and a recount of
  its API (`registry-pass quota rebuild`). (#7)
- Adds authority-signed quota records (`d` = `quota:<name>`), so an
  authority can raise one namespace's quota without editing the config. (#7)
- Adds `GET /usage/<name>` for a namespace's owner or a catalog key, and the
  `registry_pass_quota_used_bytes` and `registry_pass_quota_bytes` metrics. (#7)
- Adds an optional volume for the quota store to the Helm chart
  (`quotaStore.enabled`). (#7)

## [0.2.0]

### Added

- Adds `reserve: false` on a grant, so a CI or agent key can be given access to
  a member's own namespace without the name being reserved and the member
  locked out of it. (#4)
- Adds agent skills for operating registry-pass, writing grants, managing
  membership and setting up clients, built into the binary:
  `registry-pass skills list`, `show` and `install --dir` (any agent's skills
  directory). (#4)

### Fixed

- Fixes `config print` showing where a list came from on the line of the next
  setting instead of the list's own. (#4)

## [0.1.0]

First release: Distribution token authentication with signed Nostr logins
and authority-signed membership.

### Added

- Adds the `/token` endpoint: clients log in with their npub and a signed
  login event, and get a JWT that Distribution 2.8 and v3 both verify. (#2)
- Adds membership from events signed by authority keys, read from relays
  (with NIP-42 AUTH through a key, bunker or socket signer), files or HTTP
  feeds; revocation takes effect at the next token. (#2)
- Adds grants: per-member namespaces, per-key grants, static Basic users,
  anonymous grants, catalog access and a deny list, reloaded without restart. (#2)
- Adds `docker-credential-registry-pass`, a credential helper that signs
  login events with a key file, an environment variable, a NIP-46 bunker or a
  local socket signer. (#2)
- Adds `config check`, `config print`, `config env` and `keygen`; every
  setting has a default and an environment override. (#2)
- Adds health, readiness and Prometheus metrics endpoints, per-IP and
  per-pubkey rate limits, a distroless image and a Helm chart. (#2)
