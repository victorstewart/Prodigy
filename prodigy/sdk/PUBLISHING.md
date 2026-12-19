# SDK Publishing

This repo ships all Prodigy SDKs from one source tree, but each language should be published through its canonical distribution channel:

- C: GitHub release asset pair
  - `prodigy-sdk-c.DepoFile`
  - `prodigy-sdk-c-<version>.tar.gz`
- C++: GitHub release asset pair
  - `prodigy-sdk-cpp.DepoFile`
  - `prodigy-sdk-cpp-<version>.tar.gz`
- Rust: `crates.io`
- Go: repo subdirectory tags like `prodigy/sdk/go/v2.0.0`
- Python: PyPI
- TypeScript: npm as `@victorstewart/prodigy-sdk`

Important current package contract:

- `Prodigy::SdkCpp` is the base C++ SDK and already includes the portable Aegis surface.
- `Prodigy::SdkCppAegis` is intentionally gone.
- `Prodigy::SdkCppOpinionated` is the higher-level C++ wrapper layer.

## C And C++ Release Assets

Generate detached `depos` assets plus SDK-only tarballs with:

```bash
bash prodigy/sdk/tools/prepare_release_assets.sh
```

That workflow:

- configures and builds the standalone SDK
- stages separate C and C++ SDK package trees under `.run/`
- writes `prodigy-sdk-c.DepoFile` and `prodigy-sdk-cpp.DepoFile`
- produces `prodigy-sdk-c-<version>.tar.gz` and `prodigy-sdk-cpp-<version>.tar.gz`

The tarballs are intentionally SDK-only:

- headers
- static library for C
- CMake package config/export files
- detached depofile inventory needed by the package
- relevant docs, fixtures, and examples

They do not contain the full Prodigy repo or runtime source tree.

Their CMake package configs tell an SDK user to `cargo install` the Depos version named in the `cli/Cargo.toml` of the Depos main the release was built from, so cut a C or C++ SDK release only after that Depos version is published to crates.io.

## Rust

Publish [`rust/Cargo.toml`](./rust/Cargo.toml) to `crates.io`.

`docs.rs` is the canonical hosted docs path. The crate metadata already carries:

- repository
- homepage
- documentation

## Go

The [Go module](./go/go.mod) lives in `prodigy/sdk/go` within the `victorstewart/prodigy` repository. Prefix each release tag with that directory. For SDK 2.0.0, use the following tag.

```text
prodigy/sdk/go/v2.0.0
```

The import path includes the repository name, the module directory and the major version suffix.

```text
github.com/victorstewart/prodigy/prodigy/sdk/go/v2
```

## Python

Publish [`python/pyproject.toml`](./python/pyproject.toml) to PyPI as the primary distribution channel.

## TypeScript

Publish [`typescript/package.json`](./typescript/package.json) to npm as:

```text
@victorstewart/prodigy-sdk
```
