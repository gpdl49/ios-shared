# Reusable iOS workflows

Call `.github/workflows/ios-checks.yml` and `.github/workflows/ios-release.yml`
from a caller job with `uses: gpdl49/ios-shared/.github/workflows/<file>@<reviewed-full-commit-sha>`.
The fixture calls both workflows from its own commit. The caller owns triggers,
concurrency, TestFlight opt-in and allocation of build numbers above the current
App Store Connect baseline.

## Checks

Supply the caller-relative `project` path and its shared `scheme`. The workflow
runs Xcode in the project's parent directory. Set `xcodegen-version` to an exact
version if the workflow needs to generate the project. An empty version
selects the checked-in project. Set `package-path` to run separate Swift package
tests. Repository variables may supply `IOS_OIDC_CLIENT_ID`, or the caller can
map an app-specific variable through `ios-oidc-client-id`.

Both profiles select Xcode 27.2 and the iOS 27.2 SDK. Use `runner-profile: hosted`
for public callers. It selects GitHub's Apple Silicon `xcode-27` image, which
[installs Xcode 27.2](https://github.com/actions/runner-images/blob/main/images/macos/xcode-27-arm64-Readme.md).
The `centerpoint` profile selects `centerpoint-ios` for `gpdl49/homestacks` and
waits for its standard iOS 27.2 simulator runtime to settle before testing.
[Centerpoint runner source and setup](https://github.com/gpdl49/homestacks/tree/main/scripts/centerpoint-ios-runner).

Xcode tests run on iPhone 17 and iPad Pro 13-inch (M5). Hosted macOS runs
each device in its own job with one fresh simulator, a clean build directory,
and Xcode's build and test output. The hosted `Test iOS` job requires both
simulators to pass. It runs on `ubuntu-latest` unless `package-path` is set,
in which case it runs the package tests once on `xcode-27`. On Centerpoint, `Test iOS`
runs both simulators after its runtime settles. GitHub typically displays called jobs as
`<caller job name> / <called job name>`. Check the emitted names in the caller's
first run and coordinate any required-check ruleset changes before cutover.

## Release

Supply `project`, `scheme`, `runner-profile`, `mode`, the caller-relative
executable `release-driver`, the app's `bundle-id` and a numeric string
`build-number`. `xcodegen-version` has the same meaning as for checks.

| Mode | Result |
| --- | --- |
| `verify-unsigned` | Runs the driver's unsigned archive and archive verification without entering an environment or injecting ASC credentials. |
| `verify-signed` | Runs the driver's distribution archive, exports locally and verifies the IPA. |
| `upload` | Performs the signed checks and sends the verified file to App Store Connect. |

Both signed modes require a protected `main` push or a dispatch on protected
`main`. Set up the protected `ios-testflight` environment in the caller
repository. Put `ASC_KEY_ID`, `ASC_ISSUER_ID` and `ASC_KEY_P8` there and pass the
three names in the signed caller job. Keep the unsigned caller's secrets map
empty. [GitHub reusable workflows and environment secrets](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows#using-inputs-and-secrets-in-a-reusable-workflow).

```yaml
secrets:
  ASC_KEY_ID: ${{ secrets.ASC_KEY_ID }}
  ASC_ISSUER_ID: ${{ secrets.ASC_ISSUER_ID }}
  ASC_KEY_P8: ${{ secrets.ASC_KEY_P8 }}
```

Supply the team and client ID through the caller's `IOS_DEVELOPMENT_TEAM` and
`IOS_OIDC_CLIENT_ID` variables or set `ios-development-team` and
`ios-oidc-client-id` to map existing variables. Supply the app's
`export-options` plist for signed modes. The workflow sets `destination=export`
and the team ID on a temporary copy and preserves the other options. Keep
Jester's established uploader until Apple processing confirms equivalent
internal-only distribution for a locally exported IPA. Record processing
separately from the upload response.

The driver runs from the caller repository root. It receives `IOS_PROJECT`
and `IOS_SCHEME`, the Apple team and OIDC inputs, and in signed modes
`ASC_KEY_PATH`, `ASC_KEY_ID` and `ASC_ISSUER_ID`. Resolve the project path and
change to its parent when invoking Xcode. The workflow calls these commands
with absolute archive and app paths.

```text
driver archive <mode> <archive-path> <build-number>
driver verify-ipa <app-path>
```

The driver's `archive` command prepares and verifies the app-specific archive.
For signed modes the shared workflow locates the exported app by bundle ID,
checks the SDK, build number and distribution signature, and then runs
`verify-ipa` for app- and extension-specific metadata and entitlements.

## Fixture

`ios-fixture.yml` exercises XcodeGen, both simulators and an unsigned archive
on hosted macOS. The archive driver checks the app's bundle ID, SDK, build
number and unsigned state. It also checks that the unsigned invocation
receives no ASC credential variables.
