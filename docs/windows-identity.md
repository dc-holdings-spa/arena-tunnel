# Windows identity

Every Windows `.exe` built from this repository carries a version resource, the
Adversario brand icon and an application manifest. Without them Windows shows
the generic "Windows client" description in Task Manager.

| Field | `arena-tunnel.exe` (client) | `arena-tunnel-server.exe` |
|---|---|---|
| `FileDescription` | Arena Tunnel | Arena Tunnel Server |
| `ProductName` | Adversario Arena | Adversario Arena |
| `CompanyName` | Adversario | Adversario |
| `LegalCopyright` | © 2026 DC Holdings SpA | © 2026 DC Holdings SpA |
| `InternalName` | arena-tunnel | arena-tunnel-server |
| `OriginalFilename` | arena-tunnel.exe | arena-tunnel-server.exe |
| `FileVersion`, `ProductVersion` | release tag without `v` (`1.3.2`) | same |

The release asset is named `arena-tunnel-client-windows-amd64.exe`; the Arena
launcher installs it as `arena-tunnel.exe`, which is why `OriginalFilename`
carries the installed name.

The fixed numeric version is `major.minor.patch.0` taken from the tag. A
non-release build such as `v1.3.2-5-gabc1234-dirty` keeps `1.3.2.0` as the
numeric version and the full string in `FileVersion`. A build with no tag at all
uses `0.0.0.0` and `0.0.0-<describe>`.

The manifest declares `asInvoker` (the client does not need elevation by
default; the kill switch stays off on Windows, see `kill-switch-scope.md`),
per-monitor-v2 DPI awareness, long-path support and the Windows 10/11
`supportedOS` GUID.

Arena Tunnel registers no Windows service of its own: the Arena launcher's
service (`arena-launcher-svc`) runs it, so there is no tunnel `DisplayName` or
service description to set here.

## Build

```bash
go install github.com/tc-hib/go-winres@v0.3.3
make winres VERSION=v1.3.2        # writes client/ and server/ rsrc_windows_amd64.syso
make build-all VERSION=v1.3.2
pip install pefile
make verify-windows-identity VERSION=v1.3.2
```

`go build` links `rsrc_windows_<arch>.syso` only when `GOOS=windows`; other
targets ignore it. The `.syso` files are generated and git-ignored. Sources are
`winres/client.json`, `winres/server.json` and `assets/arena.ico` (the A mark
from the Arena launcher).

`build.sh` regenerates the client resource for `windows` targets inside its
per-build work directory, using `ARENA_TUNNEL_VERSION` or `git describe`. It
needs `go-winres` on the host and exits 70 without it.

## CI

`scripts/verify-pe.py <client|server> <version> <exe>` parses the PE with
`pefile` on Linux and fails if a field, the icon images or the manifest differ.
Set `VERSION` to `${GITHUB_REF_NAME}` in `release.yml` and to `$(git describe --tags --always)` in `ci.yml` (branch names are not versions). Workflow steps to run before the existing Windows build, in `ci.yml` and
`release.yml`:

```yaml
- name: Install go-winres
  run: go install github.com/tc-hib/go-winres@v0.3.3
- name: Embed Windows resources
  if: matrix.goos == 'windows'
  run: scripts/winres.sh "$VERSION" "${{ matrix.goarch }}"
```

and after the build:

```yaml
- name: Verify Windows identity
  if: matrix.goos == 'windows'
  run: |
    pip install pefile
    v="$VERSION"
    python3 scripts/verify-pe.py client "$v" dist/arena-tunnel-client-windows-${{ matrix.goarch }}.exe
    python3 scripts/verify-pe.py server "$v" dist/arena-tunnel-server-windows-${{ matrix.goarch }}.exe
```
