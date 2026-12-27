# Release preparation

The Docker release build creates an npm tarball, Python wheel and sdist,
dependency SBOMs, a source-commit manifest and SHA-256 checksums. It does not
upload packages or create tags.

Commit and review the release source first. From a clean working tree run

```powershell
.\docker\release.ps1 -Version 0.4.0
```

The output is `dist/release/0.4.0`. The build uses pinned base image digests,
checks package versions and archive contents, installs both packages in
containers, and checks their runtime exports. Building requires access to
package registries. Verify `SHA256SUMS` and retain the manifest with the
artifacts. Run the Docker test suite and mesh/soak tests on the same commit.

## Publishing

Confirm ownership of `@latch/sdk` on npm and `latch-sdk` on PyPI before
publishing. The recommended setup uses registry-configured trusted publishers
with a protected release environment. Configure the publisher for the exact
repository and workflow before enabling a publishing workflow. The local
build has no registry publishing credentials.

See [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) and
[PyPI trusted publishing](https://docs.pypi.org/trusted-publishers/).
An operator must authorize the actual registry upload. Do not commit tokens.
