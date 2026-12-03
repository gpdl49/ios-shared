#!/bin/bash
set -euo pipefail

if [[ "$#" != 4 || "$1" != archive || "$2" != verify-unsigned ]]; then
  echo 'Usage: release-driver.sh archive verify-unsigned <archive-path> <build-number>' >&2
  exit 1
fi
archive_path=$3
build_number=$4

if [[ ${ASC_KEY_PATH+x} || ${ASC_KEY_ID+x} || ${ASC_ISSUER_ID+x} || ${ASC_KEY_P8+x} ]]; then
  echo 'Unsigned verification received App Store Connect credentials.' >&2
  exit 1
fi

project=$(basename -- "$IOS_PROJECT")
cd -- "$(dirname -- "$IOS_PROJECT")"
xcodebuild archive -project "$project" -scheme "$IOS_SCHEME" \
  -configuration Release -destination 'generic/platform=iOS' \
  -archivePath "$archive_path" -derivedDataPath "$(dirname -- "$archive_path")/DerivedData" \
  CODE_SIGNING_ALLOWED=NO CURRENT_PROJECT_VERSION="$build_number" -quiet

app="$archive_path/Products/Applications/WorkflowFixture.app"
plist="$app/Info.plist"
[[ $(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist") == org.example.ios-workflow-fixture ]]
[[ $(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist") == "$build_number" ]]
[[ $(/usr/libexec/PlistBuddy -c 'Print :DTSDKName' "$plist") == iphoneos27.2 ]]
if codesign -d "$app" >/dev/null 2>&1; then
  echo 'Expected an unsigned fixture app.' >&2
  exit 1
fi
