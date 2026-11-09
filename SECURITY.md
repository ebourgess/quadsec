# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: on the repository page go to **Security → Report a vulnerability** (<https://github.com/ebourgess/quadsec/security/advisories/new>). Include what you found, how to reproduce it, and the quadsec version (`quadsec version`).

You can expect an acknowledgement within a week. Once a fix is released, the advisory is published and you are credited unless you prefer otherwise.

## What counts

quadsec reads untrusted unit files, so these are in scope:

- a crash, hang or excessive resource use caused by a crafted unit file or drop-in;
- output that leaks a secret value from a unit file (quadsec must only print variable names);
- a problem in the release process: binaries, checksums, signatures, the container image or the GitHub Action.

A rule that misses an insecure setting (false negative) or flags a safe one (false positive) is a normal bug: please open a regular issue.

## Supported versions

Only the latest release receives fixes.

## Verifying a release

Each release ships `checksums.txt`, a keyless cosign signature for it (`checksums.txt.sigstore.json`), SBOMs, and a GitHub build-provenance attestation:

```sh
sha256sum --check --ignore-missing checksums.txt
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/ebourgess/quadsec/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify quadsec_linux_amd64.tar.gz --repo ebourgess/quadsec
```
