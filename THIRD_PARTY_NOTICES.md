# Third-party dependencies and attribution

Waymark invokes separate upstream executables. The Waymark binary archive
keeps them as separately installed prerequisites. Asset URLs, versions and
SHA-256 digests are recorded in `scripts/dependencies.json`.

- **osquery 5.24.1**, under its Apache-2.0 license option. Copyright osquery
  contributors. See its [license](https://github.com/osquery/osquery/blob/5.24.1/LICENSE)
  and [release assets](https://github.com/osquery/osquery/releases/tag/5.24.1).
- **Grype 0.122.1**, Apache-2.0. Copyright Anchore, Inc. and contributors. See its
  [license](https://github.com/anchore/grype/blob/v0.122.1/LICENSE) and
  [release assets](https://github.com/anchore/grype/releases/tag/v0.122.1).
- **JSON for Modern C++ 3.11.3**, MIT, copyright Niels Lohmann and contributors.
  See the [license](https://github.com/nlohmann/json/blob/v3.11.3/LICENSE.MIT).
- **GoogleTest 1.14.0**, BSD-3-Clause, copyright Google LLC and contributors.
  See the [license](https://github.com/google/googletest/blob/v1.14.0/LICENSE).
  GoogleTest is a build-time test dependency.
- **OpenSSL 3**, Apache-2.0, The OpenSSL Project Authors.
  **SQLite**, public-domain dedication. **libcurl**, curl license, Daniel
  Stenberg and contributors. The system libraries are resolved by CMake.
  Record platform package versions with each artifact.
- **Advisory data** is separate from the executable license. Obtain it through
  publisher-supported distribution, retain its provenance and applicable
  terms, and review the terms before redistributing snapshots.

Run `python3 scripts/fetch.py tools /usr/local/libexec/waymark` on the target
Linux or Apple silicon macOS host, with permission to write to that directory.
The fetcher selects the platform and architecture, checks the locked SHA-256
and copies only the required executable from each verified archive. Confirm
that installed executables are readable and executable by the service account
and their parent directories are under operator control. The collector is
named `osqueryi` for shell-mode invocation and the advisory scanner is named
`grype`. Use their `--version` and `version` commands, respectively, to
diagnose pin mismatches. For advisory failures, check the pinned major schema,
snapshot expiry and scanner access to private state.
