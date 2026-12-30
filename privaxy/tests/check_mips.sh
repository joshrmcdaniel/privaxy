#!/usr/bin/env bash
# Exercise the actual release executable with the libraries used to link it.
set -euo pipefail
target=${1:?expected a Rust target}
arch=${target%%-*}
case "$target" in
    mips-unknown-linux-gnu|mipsel-unknown-linux-gnu) root="/usr/$arch-linux-gnu" ;;
    mips-unknown-linux-musl|mipsel-unknown-linux-musl) root="/usr/local/$arch-linux-muslsf" ;;
    *) echo "Unsupported MIPS target $target" >&2; exit 1 ;;
esac
binary=$(realpath "${2:-target/$target/release/privaxy}")
emulator=$(command -v "qemu-$arch")
sysroot=$(mktemp -d)
trap 'rm -rf "$sysroot"' EXIT
docker run --rm --network none --entrypoint tar "ghcr.io/cross-rs/$target:0.2.5" \
    -C "$root" -cf - lib | tar -C "$sysroot" -xf -
if [[ $target == *-musl ]]; then
    # The loader symlink in the image is absolute. Relocate it with the sysroot.
    ln -sfn libc.so "$sysroot/lib/ld-musl-$arch-sf.so.1"
fi

# Use exec so SIGHUP and SIGTERM reach the emulated daemon. Set the guest
# library path explicitly so QEMU does not use libraries from the host.
printf '#!/bin/bash\nexec %q -L %q -E LD_LIBRARY_PATH=/lib %q "$@"\n' \
    "$emulator" "$sysroot" "$binary" > "$sysroot/privaxy"
chmod 0700 "$sysroot/privaxy"
python3 -B privaxy/tests/check_deployment.py "$sysroot/privaxy"
