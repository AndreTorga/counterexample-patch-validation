#!/usr/bin/env bash
# Install the CEXVAL toolchain on Ubuntu 24.04 (also used by the Dockerfile).
#   - GCC 13 + AddressSanitizer, clang 18 + AFL++ 4.09c (+ ccache), gcov
#   - SAST tools used by AI-SSD's tcpdump profile (cppcheck, clang-tidy, flawfinder)
#   - era-matched libpcap 1.7.4 / 1.8.1, stock and exact-buffer, under /opt
#   - tcpdump and libpcap git clones under $CEXVAL_WORK/src
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"      # before any cd: $0 may be a relative path
WORK="${CEXVAL_WORK:-$(cd "$(dirname "$0")/.." && pwd)/work}"
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

$SUDO apt-get update -q
DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -q --no-install-recommends \
    build-essential gcc clang llvm afl++ autoconf automake libtool bison flex \
    libssl-dev pkg-config git ca-certificates python3 python3-pip python3-yaml \
    python3-pandas python3-requests python3-matplotlib python3-scipy \
    cppcheck clang-tidy flawfinder binutils util-linux ccache zip unzip

# AFL++'s afl-clang-fast is built against one LLVM release (17 on Ubuntu 24.04), and its
# AddressSanitizer runtime comes in a separate package.
AFL_LLVM="$(afl-clang-fast --version 2>/dev/null | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p' | head -1)"
if [ -n "$AFL_LLVM" ]; then
    DEBIAN_FRONTEND=noninteractive $SUDO apt-get install -y -q --no-install-recommends "libclang-rt-$AFL_LLVM-dev"
fi

mkdir -p "$WORK/src"
cd "$WORK/src"
[ -d tcpdump ] || git clone --quiet https://github.com/the-tcpdump-group/tcpdump.git
[ -d libpcap ] || git clone --quiet https://github.com/the-tcpdump-group/libpcap.git

for v in 1.7.4 1.8.1; do
  for variant in stock exact; do
    pfx="/opt/libpcap-$v"; [ "$variant" = exact ] && pfx="/opt/libpcap-$v-exact"
    [ -f "$pfx/lib/libpcap.a" ] && continue
    d="$WORK/src/build-libpcap-$v-$variant"; rm -rf "$d"; mkdir -p "$d"
    git -C libpcap archive "libpcap-$v" | tar -x -C "$d"
    [ "$variant" = exact ] && python3 "$HERE/patch_libpcap_exact.py" "$d/savefile.c"
    ( cd "$d" && CC=gcc CFLAGS="-O2 -g -w -fcommon -fPIC" ./configure --prefix="$pfx" --disable-shared \
        --without-libnl --disable-dbus --disable-bluetooth --disable-usb --disable-canusb \
        --disable-can --disable-packet-ring >/dev/null && make -j"$(nproc)" >/dev/null && $SUDO make install >/dev/null )
    echo "built $pfx"
  done
done
echo "setup complete (work dir: $WORK)"
