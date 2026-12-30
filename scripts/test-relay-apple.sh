#!/usr/bin/env bash
# 只使用本地模拟清单、时钟与二进制头，不请求网络或 macOS Runner。
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/relay-apple.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cp VERSION "$tmp/"
cd "$tmp"
export GITHUB_REPOSITORY=fixture/relay GITHUB_RUN_ID=42 GITHUB_OUTPUT="$tmp/output"
export GITHUB_REF=refs/heads/main GITHUB_REF_NAME=main GITHUB_SHA SCENARIO VERSION
GITHUB_SHA=$(printf 'a%.0s' {1..40})
VERSION=$(tr -d '\r' < VERSION)
export COMMUNITY_APPLE_RETRY_MINUTES=""

sleep() { echo "$1" >> sleeps; }
gh() {
  case "$*" in
    *commits/main*)
      if [[ $SCENARIO == stale || ( $SCENARIO == moved && -s sleeps ) ]]; then
        printf 'b%.0s' {1..40}; echo
      else
        echo "$GITHUB_SHA"
      fi ;;
    *--paginate*runs/42/artifacts*'select(.expired == false)'*)
      echo "relay-bin-kuku-relay-darwin-x86_64-v$VERSION"
      echo "relay-bin-kuku-relay-darwin-arm64-v$VERSION.9"
      if [[ $SCENARIO == offline ]]; then return 1; fi
      if [[ $SCENARIO == complete || ( $SCENARIO == arrived && -s sleeps ) ]]; then
        echo "relay-bin-kuku-relay-darwin-arm64-v$VERSION"
      fi ;;
    *) return 1 ;;
  esac
}
export -f gh sleep
plan() {
  : > "$GITHUB_OUTPUT"
  : > sleeps
  SCENARIO=$1 APPLE_ATTEMPT=$2 bash "$script" plan >/dev/null
}
labels=(none macos-26-intel macos-15-intel macos-26 macos-26-intel)
for round in 1 2 3 4; do
  plan partial "$round"
  grep -Fxq "label=${labels[$round]}" output
  grep -Fxq x86_64=false output
  grep -Fxq arm64=true output
  if (( round == 4 )); then [[ $(cat sleeps) == 600 ]]; else test ! -s sleeps; fi
done
for scenario in complete stale arrived moved; do
  plan "$scenario" 4
  grep -Fxq needed=false output
  if [[ $scenario == moved || $scenario == arrived ]]; then
    [[ $(cat sleeps) == 600 ]]
  else
    test ! -s sleeps
  fi
done
if plan offline 2 2>/dev/null; then exit 1; fi
test ! -s output
[[ $(cat sleeps) == $'5\n10' ]]
for delay in 0 31 bogus; do
  if COMMUNITY_APPLE_RETRY_MINUTES=$delay plan partial 4; then exit 1; fi
  test ! -s output
done
COMMUNITY_APPLE_RETRY_MINUTES=30 plan partial 4
[[ $(cat sleeps) == 1800 ]]
echo "PASS: labels, missing-only, delay/recheck, stale ref and API failure"

export GITHUB_REF=refs/tags/v1.2.3.456
for platform in linux-x86_64 linux-aarch64 darwin-arm64 darwin-x86_64 windows-x86_64.exe; do
  asset=kuku-relay-$platform
  dir=packages/relay-bin-$asset-v1.2.3.456
  mkdir -p "$dir"
  (
    cd "$dir"
    echo "$GITHUB_SHA" > "$asset.commit"
    case "$platform" in
      darwin-arm64) printf '\xcf\xfa\xed\xfe\x0c\0\0\x01' > "$asset" ;;
      darwin-x86_64) printf '\xcf\xfa\xed\xfe\x07\0\0\x01' > "$asset" ;;
      *) echo "$platform" > "$asset" ;;
    esac
    digest=$(sha256sum "$asset" | cut -d ' ' -f1)
    printf '%s  %s\n' "$digest" "$asset" > "$asset.sha256"
    if [[ $platform == windows* ]]; then
      printf '%s *%s\r\n' "$digest" "$asset" > "$asset.sha256"
      printf '%s\r\n' "$GITHUB_SHA" > "$asset.commit"
    fi
    if [[ $platform == *-x86_64 ]]; then
      alias=${asset%x86_64}x64
      cp "$asset" "$alias"
      sha256sum "$alias" > "$alias.sha256"
    fi
  )
done
bash "$script" verify
[[ $(find dist -type f | wc -l) == 14 ]]
[[ -z $(find dist -name '*.commit') ]]
reject() {
  mv dist "previous-$1"
  if bash "$script" verify >/dev/null 2>&1; then echo "Unexpected success: $1"; exit 1; fi
}
arm=kuku-relay-darwin-arm64
path="packages/relay-bin-$arm-v1.2.3.456/$arm"
cp "$path" good
digest=$(sha256sum good | cut -d ' ' -f1)
printf '%s  wrong-name\n' "$digest" > "$path.sha256"
reject filename
printf '%s  %s\n' "$digest" "$arm" > "$path.sha256"
echo invalid > "$path.commit"
reject commit
echo "$GITHUB_SHA" > "$path.commit"
echo invalid > "$path"
reject digest
(cd "$(dirname "$path")" && sha256sum "$arm" > "$arm.sha256")
reject architecture
cp good "$path"
printf '%s  %s\n' "$digest" "$arm" > "$path.sha256"
printf 'x' >> packages/relay-bin-kuku-relay-darwin-x86_64-v1.2.3.456/kuku-relay-darwin-x64
reject alias
echo "PASS: tags, text/binary checksums, commit, architecture, aliases and release allowlist"
