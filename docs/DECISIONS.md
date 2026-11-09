# Decisions

Where the implementation interprets `the original brief`, fills a gap, or departs from it.

## Open decisions from the spec (defaults taken)

1. License: Apache-2.0.
2. Default `--fail-on`: `warning`.
3. The note rules (QS003, QS005, QS018, QS019) are in the default output; `--min-severity warning` hides them.
4. Name: `quadsec`.

## Checked against Podman 6.0.2

No `podman-systemd.unit(5)` man page was installed on the build machine, so the keys were checked against the real generator instead: `/usr/libexec/podman/quadlet -dryrun` (Podman 6.0.2, in the Podman machine) accepts every key the rules read (`AppArmor=`, `Memory=`, `SeccompProfile=`, `Unmask=`, `SecurityLabelType=`, `ReadOnlyTmpfs=`, ...) for `.container`, `.pod`, `.kube`, `.build`, `.volume` and `.image` units, and accepts every good fixture. Nothing in the spec was found to contradict it.

## Parser

- Lines that are not `Key=Value`, and assignments before any section, are skipped and listed with `--debug`.
- A backslash continues a line only when it is the very last character. A continuation that runs into the end of the file ends there.
- `Unit.Sections` and `Unit.Skipped` were added to the sketched API: section headers give findings about a *missing* key a place to point at.

## Findings about missing settings

Rules such as QS003, QS004, QS015, QS018 and QS019 report an absent key. They point at the main section header (`[Container]`) of the base unit, or line 1 if there is none. An ignore comment directly above that header suppresses them.

## Discovery

- Explicit file arguments that are not Quadlet units are skipped with a message on stderr; if nothing lintable remains the exit code is 2.
- A `.conf` argument (pre-commit passes them) resolves to the units next to its drop-in directory. A `.conf` file that is no unit's drop-in (say `nginx.conf`) is ignored silently, and a run that received only such files exits 0, so the pre-commit hook does not fail on unrelated commits.
- `.artifact` units are discovered and parsed, but no rule applies to them yet.
- A drop-in shared by several units (`container.d/`) yields one finding, not one per unit.

## Drop-ins

- Only directories next to the unit are read (documented limitation).
- Template instances: `app@blue.container` gets `app@.container.d/` and then `app@blue.container.d/`. This happens only when the instance file exists; quadsec does not invent instances from a lone `app@blue.container.d/` directory.

## Mode and specifiers

- Unknown mode is treated as rootful, and the text summary says `mode: rootful, assumed`. With several units of different modes the summary says `mixed`. JSON carries `mode` plus a `modeAssumed` boolean.
- `%h` and `~` always expand to `/home/<user>` and `%t` to `/run/user/<uid>`, as the spec asks, even for rootful units where they are really `/root` and `/run`. Both forms are sensitive in every rule that matters, so findings do not change. `%S`, `%C`, `%E` and `%L` expand to the system directories (rootful or unknown) or to the XDG directories under `/home/<user>` (rootless).
- Literal `/home/NAME/...` and `/run/user/UID/...` are normalised to the same placeholders, so `/home/alice/.ssh` matches like `%h/.ssh`.

## PodmanArgs

Only the flags listed in the spec are recognised. An unknown flag's value is not consumed specially, so a value that itself looks like a known flag could be misread; this has not been a problem in practice. `--cap-add` and `--cap-drop` also accept comma-separated lists, and `--security-opt label:disable` (legacy colon form) is treated like `label=disable`.

## Rules

- **QS000** is a registered rule (so it has a docs page, shows in `quadsec rules` and SARIF, and can be disabled), but it is produced by the suppression layer, not by a check.
- **QS001** applies to `.build` as the spec says, although `podman build` has no `--privileged`.
- **QS008** also normalises literal home directories (above), and for `.volume` units treats `Type=bind` or `Options=bind` as a bind. A runtime socket under a sensitive directory is reported by QS009 only.
- **QS009** also matches `/var/run/podman`.
- **QS010** stays quiet for paths that should never be relabelled (system paths, anything QS008 flags, `/etc`, `/usr`, `/run`, `/dev`, ...). Telling someone to add `:Z` to `/etc/localtime` would be harmful advice; QS008 and QS011 cover the dangerous cases.
- **QS011** still fires when SELinux is disabled in the unit (the spec's example expects it): the label option is a trap as soon as someone re-enables SELinux. `--no-selinux` turns it off.
- **QS012**: `--cgroupns=host` is parsed but not reported (not in the spec's list).
- **QS014** skips keys ending in `_FILE` or `_PATH` and boolean values (`AUTH_ENABLED=true`), which are feature toggles, not secrets. Messages print the variable name and `***` only; the value never reaches any output format (tested).
- **QS015** is suppressed by `UserNS=auto|nomap|keep-id` in rootless mode as well as rootful: with any of those, container root no longer maps to the user that owns the unit.
- **QS016**: `.pod` units have no image key, so the rule does not apply to them (the spec had `pod?`). For `.build` units it checks `ImageTag=`. Non-registry transports (`oci-archive:`, `containers-storage:`, ...) and values containing specifiers are skipped.
- **QS017**: the `AutoUpdate=registry` downgrade to a note applies to no-tag images too.
- **QS020** also reads `--security-opt unmask=...` from `PodmanArgs=`.
- **QS021**: any `AddDevice=` is at least a warning, including CDI names such as `nvidia.com/gpu=all`.

## References

Rule pages link the exact key in `podman-systemd.unit(5)` and the matching option in `podman-run(1)` (the anchors were checked against docs.podman.io).  is cited as the Docker Benchmark as a whole: its control numbers change between versions and the controls have no stable public URLs.

## Suppression

An ignore comment applies to the first non-comment line below it, so several comment lines (ignore comments or prose) can be stacked above a key.

## Reports

- SARIF is checked by hand in a test (required properties, rule index, relative URIs): validating against the JSON schema would need a dependency. Uploading to GitHub code scanning can only be confirmed on the first push.
- SARIF `artifactLocation.uri` is the path as given on the command line (relative to the working directory, which CI runs at the repository root); absolute paths under the working directory are made relative.

## Release and CI

- Release archives carry no version in their file name (`quadsec_linux_amd64.tar.gz`), so `releases/latest/download/...` works and the GitHub Action needs no API call to resolve `latest`.
- The container image is built from `Containerfile` with Podman in a separate release job and pushed to `ghcr.io/ebourgess/quadsec`, instead of through goreleaser's Docker pipeline, so that the documented multi-stage Containerfile is the one that ships.
- Actions are pinned by commit SHA. Versions younger than a week at the time of writing were skipped in favour of the previous release.
- CI tests on Go 1.24 and on stable; staticcheck and govulncheck run on stable with pinned versions via `go run`.
- `go.mod` has no `require` block.

## Tests

- `go test ./... -update` works because every test package imports `internal/testutil`, which defines the flag.
- The optional integration test (`go test -tags integration ./internal/rules`) runs `quadlet -dryrun` over the good fixtures when `/usr/libexec/podman/quadlet` exists, with stub units for the names the fixtures refer to (`app.network`, `web.pod`, ...). It passed against Podman 6.0.2 and 5.8.9. CI runs it in the `quay.io/podman/stable` image (the `quadlet` job), where a missing generator is a failure, not a skip.
