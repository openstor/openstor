# Releasing OpenStor / 发布指南

OpenStor releases use immutable UTC timestamp tags: `RELEASE.YYYY-MM-DDTHH-MM-SSZ`. The release workflow builds a verified stable draft, manual publication publishes accepted unchanged bytes, and optional promotion updates aliases only after verifying recorded digests. Draft, publication, and promotion share the `openstor-cli-stable-promotion` concurrency lock; publication and promotion require explicit manual dispatch.

## 1. Prepare and verify

Review and update `RELEASE_NOTES.md` for each release. `buildscripts/release-notes.py` reads the notes directly from the selected tagged commit and rewrites relative Markdown links to `openstor/openstor/blob/<source SHA>/...`, preserving external links and code examples. Automatic PR/commit excerpts are disabled. Historical dated files under `docs/releases/` are supporting material, not automatic release bodies.

Require successful main `go.yml`, `codeql.yml`, and release checks on the exact source commit before tagging. A green pull request alone is not a release gate.

## 2. Build and stage a draft

`prepare-release-tag.py` creates the immutable tag and dispatches `release.yml`. The draft workflow:

1. Validates source, release notes, and the exact main CI commit; rejects published releases and prerelease drafts.
2. Builds the four launch-target binaries (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`) and checksums, and smoke-tests the Linux amd64 binary.
3. Refuses existing versioned image tags, pushes fixed-version Linux amd64/arm64 images without changing `latest`, and verifies the GHCR digest with a real startup/S3 probe.
4. Records source commit and registry digests in `release-manifest.json`, regenerates checksums to cover binaries and manifest, uploads the draft assets, downloads them again, and compares bytes. The result remains a draft until explicit publication.

## 3. Packaged acceptance and publication

Run the official openstor/openstor-cli `console-release-acceptance.yml` from `main` for the actual prepared CLI and server tags. Review its successful run, exact assets/programs/images, current profiles, and acceptance SHA-256. Local candidate reports do not unlock publication.

Then manually run `publish-release.yml` on `main` for OpenStor with `tag`, `acceptance_run_id`, and `attestation_sha256`. `release-stage.py publish` verifies unchanged accepted bytes and image identities, requires the accepted CLI partner to be public, and never rebuilds or replaces assets or updates GitHub latest. Publication across GitHub and registries is not atomic; inspect outputs before announcing.

## 4. Stable promotion

Separately dispatch Stable release promotion for an already published stable release with a verified manifest when requested. It validates source, allowed repositories, recorded digests, and timestamp ordering; only the newest published stable timestamp release may move `latest`. It verifies and updates registry aliases first, then GitHub latest. A delayed older promotion skips when a newer stable release exists.

## 5. Verify artifacts

Check the four binaries, `openstor-<tag>-checksums.txt`, `release-manifest.json`, release body, and manifest tag/source/image identities. The manifest is an identity record, not a signature or attestation. Verify downloaded checksums and container digests:

```sh
docker buildx imagetools inspect "ghcr.io/openstor/openstor:$TAG"
docker pull "ghcr.io/openstor/openstor:$TAG"
docker run --rm "ghcr.io/openstor/openstor:$TAG" --version
```

The image `--version` needs no credentials. For startup and S3 checks, configure `OPENSTOR_ROOT_USER` and `OPENSTOR_ROOT_PASSWORD`; see [container credentials](../README_DOCKER_SECURITY.md). The CLI packaged acceptance and publication details live in [openstor-cli packaged acceptance](https://github.com/openstor/openstor-cli/blob/main/docs/console-release-acceptance.md).

## Retries and boundaries

Re-run failed jobs of the original release workflow to retain successful image outputs; do not rebuild over partially published version tags. Changed accepted bytes require a new release tag and fresh acceptance. Never edit an attestation or relax validation to match changed bytes. Expired or failed acceptance requires a fresh official manual run. Historical releases without manifests are refused; non-timestamp tags are ignored for latest ordering.
