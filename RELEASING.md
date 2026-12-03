# Releasing

This guide is for maintainers. Public installation instructions are in the README.
The coordinated documentation refresh targets **0.1.1**; published versions are
immutable, so never move a released tag or replace an existing package.

## Check a candidate

Push the release commit to `main` and wait for **SDK CI** to succeed. CI retains
the checked package with its source commit and checksums for 14 days.

Run the **Release** workflow from that same `main` commit with publishing disabled:

```sh
gh workflow run release.yml --ref main -f version=0.1.1 -F publish=false
```

The workflow requires the latest push CI run for that exact commit to have
succeeded, then downloads its verified artifact. It does not rerun CI or rebuild.
Missing or expired artifacts stop the release; rerun all jobs in the original
push CI run to recreate them. Inspect the run and download its artifacts. These temporary
artifacts are not registry releases.

## Publish a checked version

Confirm the release commit and tested SDK/sidecar combination, and create the
matching `v0.1.1` tag at that exact main commit. The workflow rejects a missing or
mismatched tag. Its publishing environment allows only `main`.

```sh
gh workflow run release.yml --ref main -f version=0.1.1 -F publish=true
```

An explicit publish run promotes the same verified CI artifact.
There is no additional GitHub reviewer approval. Pull requests, ordinary pushes
and check-only runs do not publish. Inspect both registry availability and the
GitHub release afterward; do not blindly repeat a partially completed upload.

## Go

Module: [github.com/AuthRail/authrail-sdk-go](https://pkg.go.dev/github.com/AuthRail/authrail-sdk-go).
GitHub environment: **release**. There is no separate Go publisher account.
Pushing the version tag makes the module available to Go tooling, so tag creation
is itself a publication step. The workflow never creates or moves tags.

Push CI builds the source archive and compiles an independent consumer; the
check-only release run downloads that exact checked archive.
After the tag exists, the publish run checks that the public Go proxy resolves
that version to the verified commit, then creates its GitHub release.

Verify `go get github.com/AuthRail/authrail-sdk-go@v0.1.1` in an empty module and
exercise the connected Runtime flow.

[Publishing Go modules](https://go.dev/doc/modules/publishing)
