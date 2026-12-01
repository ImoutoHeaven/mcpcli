# Releasing mcpcli

Releases are built and packaged by [`.github/workflows/release.yml`](.github/workflows/release.yml)
and [`scripts/ci/package.py`](scripts/ci/package.py). Every archive bundles the compiled binary
together with `LICENSE`, `NOTICE`, `README.md`, `examples/mcpcli.json`, and
`docs/mcpcli-design.md`.

## 1. Update version and Cargo.lock

1. Set `[package].version` in `Cargo.toml` to the new `X.Y.Z` version.
2. Refresh `Cargo.lock` (`cargo check`), verify `git diff Cargo.lock` only updates `mcpcli`, and
   commit both on `main`.
3. Push `main` and ensure CI passes.

## 2. Tag and publish

```sh
git tag -a vX.Y.Z -m "mcpcli X.Y.Z"
git push origin vX.Y.Z
```

On `refs/tags/v*` pushes, `.github/workflows/release.yml`:

1. Verifies `vX.Y.Z` matches `Cargo.toml` and points to an ancestor of `origin/main`, and runs
   `test-release-archive.py` and `test-windows-pe.py`.
2. Builds all seven platform archives in parallel (with extracted-archive smoke tests on Linux,
   macOS, and Windows).
3. Verifies all seven archives exist, generates `SHA256SUMS`, verifies the live tag commit SHA, and
   publishes the GitHub Release directly.

Triggering `release.yml` manually via `workflow_dispatch` runs the full build, smoke-test, and
checksum verification without publishing a GitHub Release. Never move a published tag; ship fixes in
the next patch release.

## Platforms

| Platform ID | Archive | Build environment |
| --- | --- | --- |
| `linux-amd64` | `mcpcli-X.Y.Z-linux-amd64.tar.gz` | `rust:1.92.0-alpine3.23` on `ubuntu-24.04` (static musl) |
| `linux-arm64` | `mcpcli-X.Y.Z-linux-arm64.tar.gz` | `rust:1.92.0-alpine3.23` on `ubuntu-24.04-arm` (static musl) |
| `macos-amd64` | `mcpcli-X.Y.Z-macos-amd64.tar.gz` | `macos-15` (ARM64 runner, cross-compiled `x86_64-apple-darwin`) |
| `macos-arm64` | `mcpcli-X.Y.Z-macos-arm64.tar.gz` | `macos-15` (`aarch64-apple-darwin`) |
| `windows-amd64` | `mcpcli-X.Y.Z-windows-amd64.zip` | `windows-2022` (`x86_64-pc-windows-msvc`) |
| `windows-arm64` | `mcpcli-X.Y.Z-windows-arm64.zip` | `windows-11-arm` (`aarch64-pc-windows-msvc`) |
| `freebsd-amd64` | `mcpcli-X.Y.Z-freebsd-amd64.tar.gz` | `ubuntu-24.04` (cross-compiled `x86_64-unknown-freebsd`) |
