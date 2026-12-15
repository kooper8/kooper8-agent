# Verify a release

Every release (tag `vX.Y.Z`) publishes the image for linux/amd64 and linux/arm64 and the chart as an OCI artifact, whose default image is that image pinned by digest. Both are signed with cosign, keyless: the signature names this repository's release workflow and the tag that ran it.

```bash
cosign verify ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --certificate-identity-regexp 'https://github.com/oper8-live/oper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify ghcr.io/oper8-live/charts/oper8-agent@sha256:<chart digest> \
  --certificate-identity-regexp 'https://github.com/oper8-live/oper8-agent/.github/workflows/release.yml@refs/tags/v.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

`helm show values oci://ghcr.io/oper8-live/charts/oper8-agent --version X.Y.Z` shows the image digest a chart pins. To read the code a release runs, check out its tag.

Each release on GitHub carries the image's **SBOM** (SPDX, made by syft from the published image), as `oper8-agent-X.Y.Z.spdx.json`. The current `v0.0.1` is an exception: it is signed, but has no SBOM, provenance or release page.

## Attestations

Releases made while this repository is public also attest the SBOM and **SLSA build provenance** (which workflow, commit and runner built it) to the registry, for the image, and provenance for the chart. GitHub does not store attestations for a private repository owned by a user, so a release made while it is private has none, and the commands below find nothing for it. Verify them with the GitHub CLI:

```bash
# Provenance: built by this repository's release workflow, from a v* tag.
gh attestation verify oci://ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --repo oper8-live/oper8-agent --signer-workflow oper8-live/oper8-agent/.github/workflows/release.yml
gh attestation verify oci://ghcr.io/oper8-live/charts/oper8-agent@sha256:<chart digest> \
  --repo oper8-live/oper8-agent
# The SBOM, verified, then its packages.
gh attestation verify oci://ghcr.io/oper8-live/oper8-agent@sha256:<image digest> \
  --repo oper8-live/oper8-agent --predicate-type https://spdx.dev/Document/v2.3 --format json |
  jq -r '.[0].verificationResult.statement.predicate.packages[] | "\(.name) \(.versionInfo // "")"'
```
