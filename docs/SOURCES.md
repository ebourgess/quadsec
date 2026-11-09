# Sources: what each rule is based on

This page exists so that someone can vouch for quadsec's rules. It says, rule by rule, which published guidance supports it and which parts are quadsec's own judgment.

## How to read this, honestly

- **The rules were specified first and sourced afterwards.** The rule table in `the original brief` was written from general container-hardening practice. The sources below were then fetched and read on **2026-11-09**, and each rule was compared against them. Nothing here claims a rule was *derived* from a standard.
- **Only fetched documents are cited.** If a claim could not be matched to a document that was actually retrieved, it is listed under [Claims without a source](#claims-without-a-source).
- **Most sources are about Docker.** , OWASP and NIST describe Docker or containers in general. Applying them to Podman Quadlet is an analogy; it is a close one, since the kernel mechanisms are the same, but it is still an analogy.
- **quadsec is not a compliance tool.** A clean run does not mean a unit meets  or NIST.

Each rule has one of three statuses:

| Status | Meaning |
|---|---|
| **Supported** | A cited source makes the same recommendation. |
| **Partly** | A cited source supports the principle; the specific list, threshold or scope is quadsec's judgment. |
| **Judgment** | The sources describe the mechanism but do not recommend for or against it. The rule is quadsec's opinion. |

Severities (error, warning, note) are quadsec's judgment for **every** rule. No source assigns them.

## Sources

| ID | Document | Version retrieved | Link |
|---|---|---|---|
| BENCH | docker-bench-security, an open implementation of a Docker security benchmark v1.6.0; used only for what its checks test | commit `154869d` | <https://github.com/docker/docker-bench-security/tree/154869da6418089decf7e1ab0cfca0e1cdfc5c49/tests> |
| OWASP | OWASP Docker Security Cheat Sheet | commit `a139830` | <https://github.com/OWASP/CheatSheetSeries/blob/a13983001cb3ed79af5c52b9558db39a1cae8b0a/cheatsheets/Docker_Security_Cheat_Sheet.md> |
| NIST | NIST SP 800-190, Application Container Security Guide | September 2017 | <https://doi.org/10.6028/NIST.SP.800-190> |
| RUN | podman-run(1) | docs.podman.io "latest" on 2026-11-09 | <https://docs.podman.io/en/latest/markdown/podman-run.1.html> |
| UNIT | podman-systemd.unit(5) | docs.podman.io "latest" on 2026-11-09 | <https://docs.podman.io/en/latest/markdown/podman-systemd.unit.5.html> |
| AUTO | podman-auto-update(1) | docs.podman.io "latest" on 2026-11-09 | <https://docs.podman.io/en/latest/markdown/podman-auto-update.1.html> |
| REG | containers-registries.conf(5) | commit `df7e80d` | <https://github.com/containers/image/blob/df7e80d2d19872b61f352a8a182ec934dc0c2346/docs/containers-registries.conf.5.md> |
| CONF | containers.conf(5) | commit `a5ccdae` | <https://github.com/containers/common/blob/a5ccdae846b629b5ceaefa6ffd5c6511409c3487/docs/containers.conf.5.md> |
| CAPS | capabilities(7) | man7.org on 2026-11-09 | <https://man7.org/linux/man-pages/man7/capabilities.7.html> |

## Rule by rule

### QS001 privileged-container: Supported

- OWASP Rule #3: "Do not run containers with the --privileged flag".
- RUN, `--privileged`: the option "should almost never be set as containers can easily break out of confinement".
- NIST 3.4.3: a container in privileged mode "has access to all the devices on the host".

### QS002 dangerous-capability: Partly

- OWASP Rule #3 "Limit capabilities (Grant only specific capabilities, needed by a container)".
- CAPS describes what each capability allows, and calls `CAP_SYS_ADMIN` "overloaded".
- CONF, `default_capabilities`: none of the capabilities quadsec flags is in Podman's default set, so each one was added deliberately.

**quadsec's judgment:** which capabilities are flagged (apart from `NET_RAW`), and the split into error (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `SYS_BOOT`, `DAC_READ_SEARCH`, `BPF`, `PERFMON`, `MAC_ADMIN`, `MAC_OVERRIDE`, `SYSLOG`) and warning (`NET_ADMIN`, `NET_RAW`, `SYS_TIME`, `SYS_RESOURCE`, `MKNOD`, `LINUX_IMMUTABLE`, `AUDIT_CONTROL`). No source publishes this list or this split.

### QS003 capabilities-not-dropped: Supported

- OWASP Rule #3: "The most secure setup is to drop all capabilities `--cap-drop all` and then add only required ones."

### QS004 no-new-privileges-disabled: Supported

- OWASP Rule #4: "Always run your docker images with `--security-opt=no-new-privileges`".
- RUN, `--security-opt no-new-privileges`: describes the setuid/setgid effect.
- UNIT, `NoNewPrivileges=`: documents that the default is false.

### QS005 writable-root-filesystem: Supported

- OWASP Rule #8 "Set filesystem and volumes to read-only".
- NIST 4.4.4: "Containers should also be run with their root filesystems in read-only mode."

### QS006 selinux-separation-disabled: Partly

- OWASP Rule #6: "do not disable default security profile".
- NIST 4.4.3 recommends mandatory access control (SELinux, AppArmor) for containers.

**quadsec's judgment:** treating `SecurityLabelType=spc_t` and `unconfined_t` as equivalent to disabling; no fetched source names those types.

**Known tension:** RUN, in the `--volume` section, itself recommends `--security-opt label=disable` for containers that must mount system directories or a whole home directory, because relabelling those is worse (see QS011). quadsec still reports QS006 in that case; the rule page says so and tells the user to suppress it with a reason.

### QS007 seccomp-or-apparmor-unconfined: Supported

- OWASP Rule #6 (as above).
- NIST 3.4.3: widening the allowed system calls "may expose containers and the host OS to increased risk".

### QS008 sensitive-host-path-mounted: Partly

- BENCH implements that control by testing `/`, `/boot`, `/dev`, `/etc`, `/lib`, `/proc`, `/sys`, `/usr`.
- NIST 3.4.3, 3.5.5 and 4.5.5: "In no case should containers be able to mount sensitive directories on a host's file system".
- OWASP Rule #8: mount volumes read-only when they are only read.

**quadsec's judgment:** every path beyond the BENCH list (`/root`, `/home`, `/home/<user>`, `/var`, `/var/lib`, `/var/log`, `/run`, `/var/run`, `/etc/ssh`, `/etc/shadow`, `/etc/sudoers*`, `/etc/pki`, `/etc/ssl/private`, `~/.ssh`, `~/.gnupg`, container storage directories); the exemptions (`/etc/localtime`, `/etc/timezone`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/ssl/certs`, `/etc/pki/ca-trust/extracted`); lowering to a warning for read-only mounts; and not flagging `/lib`, which BENCH tests.

### QS009 container-runtime-socket-mounted: Supported for Docker, by analogy for the others

- OWASP Rule #1: access to the socket "is equivalent to giving unrestricted root access to your host", and "Mounting the socket read-only does not make the Docker API read-only".

**quadsec's judgment:** extending the rule to the Podman, containerd and CRI-O sockets, and recommending a socket proxy with an API allowlist. No fetched source covers either.

### QS010 bind-mount-missing-selinux-label: Judgment

- RUN, `--volume`: documents that on SELinux systems a bind mount needs a label and that `:z` / `:Z` set it.

This is a fact about how Podman works, not a security recommendation from any source. quadsec reports it because the usual reaction to the resulting permission error is to disable SELinux for the container (QS006). That reasoning is quadsec's own.

### QS011 selinux-relabel-system-path: Supported

- RUN, `--volume`: "Do not relabel system files and directories. Relabeling system content might cause other confined services on the machine to fail." The same passage uses mounting a whole home directory as its example.

**quadsec's judgment:** the exact path list (`/`, `/etc`, `/usr`, `/var`, `/home`, `/home/<user>`, `/root`, `/run`, `/tmp`, `/boot`, `/opt`).

### QS012 host-namespace-shared: Supported

- Network:  5.10; RUN, `--network host`: "use of this option may be considered a security vulnerability".
- PID:  5.16; RUN, `--pid host`: "considered insecure".
- IPC:  5.17; RUN, `--ipc host`: "considered insecure".
- UTS:  5.21 only. RUN describes the option without a warning.
- User namespace:  5.31.

**quadsec's judgment:** skipping the user-namespace check for rootless units, and skipping the network check for containers that join a pod.

### QS013 port-published-all-interfaces: Supported

- OWASP Rule #5a: recommends binding published ports to `127.0.0.1`, because Docker's own firewall rules bypass UFW.

### QS014 plaintext-secret-in-environment: Partly

- OWASP Rule #12 "Utilize Docker Secrets for Sensitive Data Management".
- NIST 3.1.4 and 4.1.4 "Embedded clear text secrets".

The sources are about secrets in images, Dockerfiles and command lines. Applying them to `Environment=` in a unit file is an analogy.

**quadsec's judgment:** the variable-name pattern (`pass`, `secret`, `token`, `api_key`, `private_key`, `access_key`, `credential`, `auth`), and skipping `*_FILE`, `*_PATH` and boolean values. This is a heuristic with both false positives and false negatives.

### QS015 runs-as-root: Supported

- OWASP Rule #2 "Set a user", and Rule #11 "Run Docker in rootless mode" for the rootless distinction.

**quadsec's judgment:** lowering to a note for rootless units, and staying quiet when `UserNS=auto`, `nomap` or `keep-id` is set.

### QS016 unqualified-image-name: Supported

- REG, "Short-Name Aliasing": unqualified-search registries carry "the risk of hitting squatted registry namespaces", and it is "highly recommended to always use fully-qualified image references".
- UNIT, `Image=`: "It is recommended to use a fully qualified image name rather than a short name".
- UNIT and AUTO: `AutoUpdate=registry` "Requires a fully-qualified image reference".

### QS017 mutable-image-tag: Supported

- NIST 4.2.2: use "immutable names that specify discrete versions of images", and be "cautious to not overly trust" a "latest" tag.

 has no matching control.  5.28 mentions image versions but addresses a different concern, so it is not cited.

**quadsec's judgment:** lowering to a note when `AutoUpdate=registry` is set.

### QS018 missing-healthcheck: Supported


**quadsec's judgment:** the advice to combine it with `HealthOnFailure=kill` and `Restart=`. The rule also cannot see a health check defined in the image itself, so it can report a unit whose image already has one.

### QS019 no-memory-limit: Supported

- OWASP Rule #7 "Limit resources (memory, CPU, file descriptors, processes, restarts)".

### QS020 kernel-paths-unmasked: Judgment

- RUN, `--security-opt unmask`: documents the option and lists the paths Podman masks or makes read-only by default (`/proc/kcore`, `/proc/keys`, `/sys/firmware`, ...).

No fetched source says "do not unmask". The rule rests on the reasoning that Podman masks those paths for a reason and `Unmask=` removes that default. The claim that they "leak kernel and host information" is quadsec's wording.

### QS021 host-device-exposed: Partly

- NIST 3.4.3 (device access as the danger of privileged mode).

**quadsec's judgment:** raising raw disks (`/dev/sd*`, `/dev/nvme*`, `/dev/vd*`, `/dev/xvd*`) and `/dev/mem`, `/dev/kmem`, `/dev/port` to an error.

### QS000 invalid-ignore

Not a security rule. It reports mistakes in quadsec's own suppression comments.

## Summary

| Status | Rules |
|---|---|
| Supported | QS001, QS003, QS004, QS005, QS007, QS009 (Docker socket), QS011, QS012, QS013, QS015, QS016, QS017, QS018, QS019 |
| Partly | QS002, QS006, QS008, QS014, QS021 |
| Judgment | QS010, QS020 |

## Claims without a source

These statements appear in rule messages or rule pages and were **not** matched to a fetched document. They are believed to be correct, but nobody should vouch for them on the strength of this page.

- QS011: that `:Z` on a home directory can "lock you out of SSH". Podman's documentation only says relabelling system content "might cause other confined services on the machine to fail".
- QS014: that unit files are usually world-readable and that their environment is visible through `systemctl show`, `podman inspect` and `/proc`.
- QS009: that a socket proxy with an API allowlist is an adequate mitigation.
- QS013: that Podman, like Docker, can bypass a host firewall front-end. OWASP documents this for Docker only; the rule page words it accordingly.
- QS020: that the masked paths leak host information.
- QS006: that `spc_t` and `unconfined_t` remove SELinux confinement for a container.

## Not checked

- Any a Docker security benchmark version other than v1.9.0.
- Hadolint and kube-linter rule lists, which the spec names as the model for quadsec's style.


All section 5 control numbers cited here are the same in v1.9.0 and in BENCH (v1.6.0). Two section 4 numbers differ:

| Used for | v1.9.0 | v1.6.0 (BENCH) |
|---|---|---|
| QS018, health check in the image | 4.5 | 4.6 |
| QS014, secrets | 4.9 | 4.10 |

## Re-verifying

Open the pinned links in the Sources table and search for the quoted words. For the Podman man pages, which are not pinned, compare against the Podman version you run: `man podman-run` and `man podman-systemd.unit`.

When a rule changes, or a source is updated, update this page in the same commit.
