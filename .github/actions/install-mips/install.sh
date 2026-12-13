#!/bin/bash
# Download the Bootlin mips32 tarball, check it against the pinned hash,
# and unpack it into ~/mipstc. Reads VERSION and SHA256 from the
# environment that action.yml sets from its inputs.
set -euo pipefail

url="https://toolchains.bootlin.com/downloads/releases/toolchains/mips32/tarballs/mips32--glibc--${VERSION}.tar.xz"
curl -sSL -o /tmp/mipstc.tar.xz "$url"
echo "$SHA256  /tmp/mipstc.tar.xz" | sha256sum -c -
mkdir -p ~/mipstc && tar -xJf /tmp/mipstc.tar.xz -C ~/mipstc --strip-components=1
