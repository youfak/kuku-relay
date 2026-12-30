#!/usr/bin/env bash
set -euo pipefail

version=$(tr -d '\r' < VERSION)
if [[ "$GITHUB_REF" == refs/tags/v* ]]; then version=${GITHUB_REF#refs/tags/v}; fi
[[ "$version" =~ ^[0-9]+([.][0-9]+){3}$ ]] || exit 2

# API 失败或分页中断时，不得将空响应或残缺清单当成需要全量构建。
query() {
  local i response
  for i in 1 2 3; do
    if response=$(gh api "$@"); then printf '%s\n' "$response"; return 0; fi
    if ((i < 3)); then sleep "$((i * 5))"; fi
  done
  echo "::error::Failed to query workflow state" >&2
  return 1
}

plan() {
  local label head_sha names arch minutes=${COMMUNITY_APPLE_RETRY_MINUTES:-10}
  local waited=false arm64=false x86_64=false
  case "$APPLE_ATTEMPT" in
    1|4) label=macos-26-intel ;;
    2) label=macos-15-intel ;;
    3) label=macos-26 ;;
    *) exit 2 ;;
  esac
  while true; do
    head_sha=$(query "repos/$GITHUB_REPOSITORY/commits/$GITHUB_REF_NAME" --jq .sha)
    [[ "$head_sha" =~ ^[a-f0-9]{40}$ ]] || exit 1
    if [[ "$head_sha" != "$GITHUB_SHA" ]]; then
      echo "::notice::Ref moved; skipping obsolete macOS build."
      echo needed=false >> "$GITHUB_OUTPUT"
      return
    fi
    names=$(query --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts?per_page=100" \
      --jq '.artifacts[] | select(.expired == false) | .name')
    for arch in x86_64 arm64; do
      if grep -Fxq "relay-bin-kuku-relay-darwin-$arch-v$version" <<< "$names"; then
        printf -v "$arch" false
      else
        printf -v "$arch" true
      fi
    done
    if [[ "$arm64" == false && "$x86_64" == false ]]; then
      echo needed=false >> "$GITHUB_OUTPUT"
      return
    fi
    if [[ "$APPLE_ATTEMPT" != 4 || "$waited" == true ]]; then break; fi
    [[ "$minutes" =~ ^([1-9]|[12][0-9]|30)$ ]] || { echo "::error::Expected retry delay 1..30"; exit 2; }
    echo "Rechecking missing macOS packages in $minutes min."
    sleep "$((minutes * 60))"
    waited=true
  done
  printf '%s\n' needed=true "label=$label" "version=$version" "x86_64=$x86_64" "arm64=$arm64" | tee -a "$GITHUB_OUTPUT"
}

build() {
  local arch=$1 target asset=kuku-relay-darwin-$1
  case "$arch" in
    arm64) target=aarch64-apple-darwin ;;
    x86_64) target=x86_64-apple-darwin ;;
    *) exit 2 ;;
  esac
  rustup target add "$target"
  KUKU_RELAY_BUILD_VERSION="$version" cargo build --release --locked --target "$target"
  mkdir -p "out/$arch"
  cp "target/$target/release/kuku-relay" "out/$arch/$asset"
  cd "out/$arch"
  [[ "$(lipo -archs "$asset")" == "$arch" ]]
  git rev-parse HEAD > "$asset.commit"
  [[ "$(cat "$asset.commit")" == "$GITHUB_SHA" ]]
  shasum -a 256 "$asset" > "$asset.sha256"
  if [[ "$arch" == x86_64 ]]; then
    cp "$asset" kuku-relay-darwin-x64
    shasum -a 256 kuku-relay-darwin-x64 > kuku-relay-darwin-x64.sha256
  fi
}

# 发布只复制清单内的文件，不合并各平台的下载目录或发布内部提交标记。
verify_file() {
  local file=$1 digest checksum
  test -s "$file"
  digest=$(sha256sum "$file" | cut -d ' ' -f1)
  checksum=$(tr -d '\r' < "$file.sha256")
  # Windows Git Bash 默认生成二进制模式的 * 标记。
  [[ "$checksum" == "$digest  $file" || "$checksum" == "$digest *$file" ]]
  cp "$file" "$file.sha256" "$dist/"
}

verify() {
  local platform asset alias dist="$PWD/dist"
  mkdir "$dist"
  for platform in linux-x86_64 linux-aarch64 darwin-arm64 darwin-x86_64 windows-x86_64.exe; do
    asset=kuku-relay-$platform
    (
      cd "packages/relay-bin-$asset-v$version"
      echo "Checking $asset at $GITHUB_SHA"
      [[ "$(tr -d '\r' < "$asset.commit")" == "$GITHUB_SHA" ]]
      verify_file "$asset"
      # 在 Linux 复核小端 64 位 Mach-O 的 magic 和 cputype，避免同名错包。
      case "$platform" in
        darwin-arm64)  [[ $(od -An -tx1 -N8 "$asset" | tr -d ' ') == cffaedfe0c000001 ]] ;;
        darwin-x86_64) [[ $(od -An -tx1 -N8 "$asset" | tr -d ' ') == cffaedfe07000001 ]] ;;
      esac
      if [[ "$platform" == *-x86_64 ]]; then
        alias=${asset%x86_64}x64
        cmp "$asset" "$alias"
        verify_file "$alias"
      fi
    )
  done
}

case "$1" in
  plan) plan ;;
  build) build "$2" ;;
  verify) verify ;;
  *) exit 2 ;;
esac
