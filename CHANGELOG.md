# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Windows `.exe` files now embed a version resource, the Adversario brand icon
  and an application manifest, so Task Manager and Apps show "Arena Tunnel" by
  Adversario instead of "Windows client". `ProductName` is "Adversario Arena",
  `CompanyName` "Adversario", `LegalCopyright` "© 2026 DC Holdings SpA";
  `FileVersion`/`ProductVersion` come from the release tag. The manifest keeps
  `asInvoker`, declares per-monitor-v2 DPI awareness and Windows 10/11
  compatibility.
- `scripts/winres.sh` generates the resources with `go-winres`;
  `scripts/verify-pe.py` and `make verify-windows-identity` check the built
  binaries on Linux. `build.sh` embeds them in per-student Windows builds.
  See `docs/windows-identity.md`.

## [v1.3.2] — unreleased

### Fixed

- Fresh clients now pair against `https://arena.adversario.ai` and use
  `wg-byoc.adversario.ai` by default. Existing paired profiles retain their
  configured control-plane and WireGuard hosts.

## [v1.2.0] — 2026-10-21

### Changed

- Arena clients now consume a versioned owner-scoped network profile, reconcile
  enrollment route changes while connected, and configure/revert Arena DNS on
  Windows and Linux.
- Remote Operator reconnects reuse the pre-resolved WSS edge addresses so an
  interrupted tunnel cannot deadlock on the DNS resolver carried inside it.

### Security

- Removed the static `10.128.0.0/9` client route. Profiles containing broad,
  foreign, duplicate, non-canonical, or unapproved DNS routes fail closed.

## [v1.1.0] — 2026-06-25

### Added

- **Connection banner**: after the WireGuard tunnel comes up, `arena-tunnel` fetches
  `/api/users/me/c2-state` (using the stored revocation token) and prints a
  formatted box with tunnel IP, edge IP, listener bind IP + port, SNI cover domain,
  and HMAC attribution cookie name + value — the same data shown in the Weapons tab,
  right in the terminal. Non-fatal: silently skipped when the slot is not yet
  provisioned or the server is unreachable.

## [v0.1.0] — 2026-06-04

### Added

- Initial public release, extracted from the Adversario Arena monorepo via `git subtree split`.
- `arena-tunnel-server` — Go binary that bridges WSS↔UDP. Forwards binary WebSocket frames as UDP datagrams to a local WireGuard kernel interface.
- `arena-tunnel-client` (also known as `arena-tunnel`) — Go binary that creates a TUN device, runs `wireguard-go` in-process, and wraps the WG UDP path through WSS to the server. Credentials baked at compile-time via `-ldflags`.
- `build.sh` — helper for control planes to compile per-user binaries on-demand.
- Cross-compile matrix: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64.
- Bundled `wintun.dll` for the Windows TUN driver.
- Documentation: README, ARCHITECTURE, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT.

### Known limitations

- IPv6 inside the tunnel is untested (the outer WSS path is IPv4-only by default).
- macOS requires `sudo` on first run because we don't yet ship a launchd service.
- Windows on ARM64 is not packaged (wintun-arm64 is still beta upstream).
