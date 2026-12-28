#!/usr/bin/env bash
# Build the libmicrohttpd static library used by the installer.
# Dependency version and URL match upstream ps5-webkit-remote-loader/build_deps.sh.
# Output stays outside the source tree under retail-stack/build/.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RETAIL_STACK="$(cd "$ROOT/../../.." && pwd)"
SDK="${PS5_PAYLOAD_SDK:-/tmp/ps5-sdk-nxg-build}"
PREFIX="${MHD_PREFIX:-$RETAIL_STACK/build/jailbreak-1442/deps/microhttpd}"
WORK="${WORK_DIR:-$RETAIL_STACK/build/jailbreak-1442/deps/microhttpd-src}"
VERSION="1.0.1"
URL="https://ftp.gnu.org/gnu/libmicrohttpd/libmicrohttpd-${VERSION}.tar.gz"
TARBALL_SHA256="a89e09fc9b4de34dde19f4fcb4faaa1ce10299b9908db1132bbfa1de47882b94"
JOBS="${JOBS:-4}"

if [ ! -x "$SDK/bin/prospero-clang" ]; then
  echo "PS5 SDK not usable at $SDK; set PS5_PAYLOAD_SDK or --sdk." >&2
  exit 2
fi

mkdir -p "$WORK" "$PREFIX"
TARBALL="$WORK/libmicrohttpd-${VERSION}.tar.gz"
if [ ! -f "$TARBALL" ]; then
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$TARBALL" "$URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$TARBALL" "$URL"
  else
    echo "Need curl or wget to fetch $URL" >&2
    exit 2
  fi
fi

ACTUAL_SHA="$(shasum -a 256 "$TARBALL" | awk '{print $1}')"
if [ "$ACTUAL_SHA" != "$TARBALL_SHA256" ]; then
  echo "Tarball SHA-256 mismatch: $ACTUAL_SHA" >&2
  echo "Expected: $TARBALL_SHA256" >&2
  exit 1
fi

rm -rf "$WORK/libmicrohttpd-${VERSION}"
tar -C "$WORK" -xf "$TARBALL"
cd "$WORK/libmicrohttpd-${VERSION}"

export PATH="$SDK/bin:$PATH"
export CC=prospero-clang CXX=prospero-clang++ AR=prospero-ar NM=prospero-nm RANLIB=prospero-ranlib
./configure --host=x86_64-pc-freebsd12 \
            --disable-shared --enable-static \
            --disable-curl --disable-examples \
            --prefix="$PREFIX"
make -j"$JOBS"
make install

if [ ! -f "$PREFIX/lib/libmicrohttpd.a" ] || [ ! -f "$PREFIX/include/microhttpd.h" ]; then
  echo "libmicrohttpd install did not produce static lib/header under $PREFIX" >&2
  exit 1
fi
echo "libmicrohttpd ${VERSION} ready at $PREFIX"
