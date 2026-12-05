# quadsec

`quadsec` is a security linter for [Podman Quadlet](https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html) unit files, namely the `.container`, `.pod`, `.build`, `.volume`, `.kube`, `.network` and `.image` files that systemd turns into containers. It reads them the way Quadlet does, drop-ins included, and flags the things that quietly give a container more access to the host than you meant: `--privileged`, disabled SELinux or seccomp, sensitive bind mounts, the runtime socket, host namespaces, secrets in plain text, `latest` image tags.

Think of it as Hadolint for Dockerfiles or kube-linter for Kubernetes manifests, but for Quadlet. It's a single static binary with no dependencies, it runs offline and doesn't need Podman installed, and it reports as text, JSON, SARIF or GitHub annotations.

## Validators already exist, but this is different

`quadlet -dryrun` and [quadlet-lint](https://karoltheguy.github.io/quadlet-lint/) tell you whether a unit is *valid*: unknown keys, missing keys, conflicting keys. `quadsec` asks a different question: is it *safe*? It doesn't validate syntax; lines it can't parse are skipped (run with `--debug` to see them). Use both.

## Install

```sh
# Go
go install github.com/ebourgess/quadsec/cmd/quadsec@latest

# Release binary (linux/darwin, amd64/arm64) from
# https://github.com/ebourgess/quadsec/releases (verify against checksums.txt)

# Container
podman run --rm -v "$PWD:/src:ro,Z" -w /src ghcr.io/ebourgess/quadsec .
```

As a [pre-commit](https://pre-commit.com) hook:

```yaml
repos:
  - repo: https://github.com/ebourgess/quadsec
    rev: v1.0.0 # use the latest release tag
    hooks:
      - id: quadsec
```

## Quick start

```console
$ quadsec examples/bad.container
examples/bad.container:4: warning[QS004] NoNewPrivileges is not enabled: processes can gain privileges through setuid binaries; set NoNewPrivileges=true
examples/bad.container:7: error[QS009] Podman socket bind-mounted (/run/podman/podman.sock): grants root-equivalent control of the host; use a socket proxy with an API allowlist
examples/bad.container:8: error[QS008] sensitive host path %h (/home/<user>) bind-mounted read-write: the container can read and modify the host; mount a narrower path, read-only if possible
examples/bad.container:11: warning[QS014] secret-looking variable DB_PASSWORD=*** set in plain text in Environment=; use `podman secret create` and Secret=name,type=env,target=DB_PASSWORD
examples/bad.container:12: error[QS002] dangerous capability CAP_SYS_ADMIN added: it can be used to escape the container; remove it
...
1 file, 6 errors, 6 warnings, 5 notes (mode: rootful, assumed)
```

[`examples/good.container`](examples/good.container) is a hardened unit that passes with no findings. Findings about a *missing* setting (no `User=`, no health check, ...) point at the `[Container]` section header.

## Usage

```
quadsec [check] [flags] PATH...      lint files or directories ("-" reads stdin)
quadsec rules [--format text|json|markdown]
quadsec explain QS008
quadsec version
```

Directories are walked recursively, but hidden directories, `vendor/` and drop-in directories (`*.d/`) are not linted on their own. Flags can go before or after the paths.

| Flag | Default | Meaning |
|---|---|---|
| `--format` | `text` | `text`, `json`, `sarif` or `github` |
| `-o`, `--output` | stdout | write the report to a file |
| `--fail-on` | `warning` | lowest severity that makes the exit code 1: `error`, `warning`, `note` or `none` |
| `--min-severity` | `note` | hide findings below this severity (does not affect `--fail-on`) |
| `--mode` | `auto` | `auto`, `rootful` or `rootless` |
| `--disable`, `--enable-only` | | comma-separated rule IDs |
| `--no-dropins` | off | lint the unit file without its drop-ins |
| `--no-selinux` | off | the hosts do not use SELinux: turns off QS010 and QS011 |
| `--require-ignore-reason` | off | report ignore comments without a `-- reason` |
| `--stdin-filename` | | file name to assume for `-`, e.g. `web.container` |
| `--no-color` | off | never colour the output (`NO_COLOR` is honoured; colour is only used on a terminal) |
| `--debug` | off | print lines the parser skipped to stderr |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | no findings at or above `--fail-on` |
| `1` | findings at or above `--fail-on` |
| `2` | usage error, I/O error, or no lintable files found |

### Rootful or rootless

Some rules care whether the unit runs under rootful or rootless Podman: root inside a rootless container is just your own user, not the host's. With `--mode auto` quadsec guesses from the path: units under `~/.config/containers/systemd/` or `/etc/containers/systemd/users/` are rootless, units under `/etc/containers/systemd/` are rootful. Anywhere else (a Git checkout, say) it can't tell, so it assumes rootful (the stricter case) and says so in the summary: `mode: rootful, assumed`. Pass `--mode rootless` if your repository holds user units.

### Drop-ins

Drop-ins (`container.d/`, `foo-.container.d/`, `foo-bar.container.d/`) are merged the way Quadlet merges them, `Key=` resets included, and a finding points at the exact drop-in file and line that set the offending value. Passing a `.conf` file directly lints the unit it belongs to.

### JSON output

```json
{
  "version": "1.0.0",
  "mode": "rootful",
  "modeAssumed": true,
  "findings": [
    {
      "rule": "QS009",
      "name": "container-runtime-socket-mounted",
      "severity": "error",
      "message": "Podman socket bind-mounted (/run/podman/podman.sock): grants root-equivalent control of the host; use a socket proxy with an API allowlist",
      "file": "examples/bad.container",
      "line": 7
    }
  ],
  "summary": { "files": 1, "errors": 1, "warnings": 0, "notes": 0 }
}
```

The field names are stable. `mode` is `rootful`, `rootless` or `mixed`; `modeAssumed` is true when no path revealed the mode; `severity` is `error`, `warning` or `note`; `findings` is sorted by file, line and rule.

## Rules

`quadsec explain QSxxx` prints a rule's full page: why it matters, a bad and a good example, and how to fix it.

<!-- rules:start (generated by go generate ./...; do not edit) -->
| ID | Name | Severity | Applies to | Summary |
|---|---|---|---|---|
| [QS000](docs/rules/QS000.md) | invalid-ignore | warning | .container, .pod, .build, .volume, .kube, .network, .image, .artifact | A quadsec:ignore comment is malformed, names an unknown rule, or lacks a required reason. |
| [QS001](docs/rules/QS001.md) | privileged-container | error | .container, .build | The container runs with --privileged. |
| [QS002](docs/rules/QS002.md) | dangerous-capability | error | .container, .build | A capability that weakens or breaks container isolation is added. |
| [QS003](docs/rules/QS003.md) | capabilities-not-dropped | note | .container | The container keeps Podman's default capability set. |
| [QS004](docs/rules/QS004.md) | no-new-privileges-disabled | warning | .container | Processes in the container can gain privileges through setuid binaries. |
| [QS005](docs/rules/QS005.md) | writable-root-filesystem | note | .container | The container's root filesystem is writable. |
| [QS006](docs/rules/QS006.md) | selinux-separation-disabled | error | .container, .pod, .build | SELinux separation is disabled or replaced by an unconfined type. |
| [QS007](docs/rules/QS007.md) | seccomp-or-apparmor-unconfined | error | .container | The seccomp or AppArmor profile is set to unconfined. |
| [QS008](docs/rules/QS008.md) | sensitive-host-path-mounted | error | .container, .pod, .build, .volume | A sensitive host path is bind-mounted into the container. |
| [QS009](docs/rules/QS009.md) | container-runtime-socket-mounted | error | .container, .pod, .build | A container runtime socket is bind-mounted into the container. |
| [QS010](docs/rules/QS010.md) | bind-mount-missing-selinux-label | warning | .container, .pod, .build | A bind mount has no SELinux relabel option. |
| [QS011](docs/rules/QS011.md) | selinux-relabel-system-path | error | .container, .pod, .build | `:z` or `:Z` is used on a system path or a whole home directory. |
| [QS012](docs/rules/QS012.md) | host-namespace-shared | warning | .container, .pod, .kube, .build | The container shares a host namespace (network, PID, IPC, UTS or user). |
| [QS013](docs/rules/QS013.md) | port-published-all-interfaces | note | .container, .pod, .kube | A port is published on all host interfaces. |
| [QS014](docs/rules/QS014.md) | plaintext-secret-in-environment | warning | .container, .build | A secret-looking environment variable is set in plain text. |
| [QS015](docs/rules/QS015.md) | runs-as-root | warning | .container | The container process runs as root. |
| [QS016](docs/rules/QS016.md) | unqualified-image-name | warning | .container, .image, .build | The image name does not include a registry. |
| [QS017](docs/rules/QS017.md) | mutable-image-tag | warning | .container, .image | The image has no tag or uses the mutable `latest` tag. |
| [QS018](docs/rules/QS018.md) | missing-healthcheck | note | .container | The container has no health check. |
| [QS019](docs/rules/QS019.md) | no-memory-limit | note | .container | The container has no memory limit. |
| [QS020](docs/rules/QS020.md) | kernel-paths-unmasked | error | .container | Kernel interfaces under /proc or /sys are unmasked. |
| [QS021](docs/rules/QS021.md) | host-device-exposed | warning | .container, .build | A host device is passed into the container. |
<!-- rules:end -->

**What the rules are based on:** [docs/SOURCES.md](docs/SOURCES.md) lists, rule by rule, the published guidance that supports it (OWASP, NIST SP 800-190, the Podman man pages) and which parts are quadsec's own judgment. quadsec is a hardening linter, not a compliance tool.

Rules with two severities report the higher one for the dangerous cases (for example QS002 is an error for `SYS_ADMIN` and a warning for `NET_RAW`); the table shows the default.

## Suppressing findings

Put a full-line comment directly above the key (systemd has no trailing comments):

```ini
[Container]
# quadsec:ignore QS013 -- public web server, the firewall is managed elsewhere
PublishPort=443:443
```

For findings about a missing setting, put the comment above the `[Container]` header, or suppress the rule for the whole unit (base file and drop-ins) from anywhere in the file:

```ini
# quadsec:ignore-file QS018,QS019 -- one-shot batch job
```

Several IDs can be separated by commas. A typo in a rule ID is reported as `QS000`, and `--require-ignore-reason` makes the `-- reason` part mandatory. `--disable` and `--enable-only` filter rules globally.

## CI

### GitHub Action

```yaml
jobs:
  quadsec:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # to upload SARIF
    steps:
      - uses: actions/checkout@v4
      - uses: ebourgess/quadsec@v1.0.0 # pin a release tag or commit SHA
        id: quadsec
        with:
          path: quadlets/
          fail-on: warning
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: ${{ steps.quadsec.outputs.sarif-file }}
```

Inputs: `path` (default `.`), `version` (default `latest`), `fail-on` (default `warning`), `args` (extra flags) and `sarif` (default `true`). The action downloads the release for the runner's OS and architecture and verifies it against `checksums.txt`. With `sarif: false` it prints GitHub annotations instead.

### Anywhere else

```sh
quadsec --format sarif -o quadsec.sarif --fail-on none .   # for code scanning
quadsec --format github .                                   # annotations in a workflow log
quadsec --fail-on error .                                   # gate on errors only
```

## Limitations

- **Drop-ins are only read next to the unit.** Real Quadlet also merges drop-ins across its search paths (`/usr/share`, `/etc`, `~/.config`).
- **No Kubernetes YAML analysis.** For `.kube` units only the `[Kube]` keys are checked; lint the YAML with kube-linter.
- **Mode detection is a heuristic** based on the file path; use `--mode` in repositories.
- **No syntax validation, no image scanning, no look at the running host.** Use quadlet-lint, Trivy or Grype for those.
- Template instances get their `name@instance.container.d/` drop-ins only when a `name@instance.container` file exists.

See [docs/DECISIONS.md](docs/DECISIONS.md) for the judgment calls behind the implementation.

## Development

```sh
go test ./...            # unit, fixture, golden and CLI tests
go test ./... -update    # regenerate golden files under testdata/golden
go generate ./...        # regenerate docs/rules/*.md and the rules table above
```

Each rule lives in `internal/rules/qsNNN_*.go`, with fixtures in `testdata/rules/QSNNN/{bad,good}/` and its documentation snippet in `internal/rules/docs/QSNNN.txt`. Rule IDs are permanent.

## License

[MIT](LICENSE). To report a vulnerability, see [SECURITY.md](SECURITY.md).
