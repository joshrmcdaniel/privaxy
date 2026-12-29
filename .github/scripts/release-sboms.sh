#!/usr/bin/env bash
# Generate one SPDX document per release asset without running package scripts.
set -euo pipefail
shopt -s failglob

assets=${1:?release assets directory required}
version=${2:?release version required}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SYFT_CHECK_FOR_APP_UPDATE=false
export SYFT_FILE_METADATA_SELECTION=all

for asset in "$assets"/privaxy-"$version"-*-linux-{gnu,musl} "$assets"/*.deb "$assets"/*.rpm; do
  name=$(basename "$asset")
  source="file:$asset"
  if [[ "$name" == *.deb || "$name" == *.rpm ]]; then
    # Syft reads the package metadata from the archive and the Rust dependency
    # list from the installed binary. Keep each package in its own directory.
    root="$work/$name"
    mkdir "$root"
    cp "$asset" "$root/"
    if [[ "$name" == *.deb ]]; then
      dpkg-deb --extract "$asset" "$root"
    else
      bsdtar -xf "$asset" -C "$root"
    fi
    source="dir:$root"
  fi

  echo "Generating $name.spdx.json"
  syft scan -q "$source" --source-name "$name" --source-version "$version" \
    -o "spdx-json=$asset.spdx.json"

  # Reject inventories that missed the embedded crates or the release file.
  sha256=$(sha256sum "$asset" | cut -d ' ' -f 1)
  jq -e --arg crate "pkg:cargo/privaxy@$version" --arg sha256 "$sha256" '
    any(.packages[].externalRefs[]?; .referenceLocator == $crate) and
    any((.packages[], .files[]?).checksums[]?;
      .algorithm == "SHA256" and .checksumValue == $sha256)
  ' "$asset.spdx.json" >/dev/null || {
    echo "::error::Missing Privaxy dependency metadata or SHA-256 checksum for $name"
    exit 1
  }
done
