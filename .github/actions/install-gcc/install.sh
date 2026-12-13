#!/bin/bash
# Install the gcc and g++ packages of version VERSION from the Ubuntu
# suite SUITE, then make them the gcc, g++, cc, c++, cpp and gcov that
# PATH finds first. Reads
# VERSION and SUITE from the environment that action.yml sets from its
# inputs. test/docker-check.Dockerfile and test/docker-aes-runtime-qemu.sh
# run this script too, as root and with no sudo.
#
# The suite is added beside the runner's own, under the archive key the
# runner already trusts. An apt preference gives every package of the
# suite the priority -1, which apt never installs, and gives the packages
# of the gcc-<major> source the priority 500. So apt takes gcc, g++,
# their runtime libraries and nothing else from the suite.
#
# g++ moves with gcc for clang's sake. clang takes the newest gcc
# installation that holds libstdc++'s headers, and it warns, as an error
# under -Werror, when a newer installation holds none.
set -euo pipefail

sudo=()
[ "$(id -u)" = 0 ] || sudo=(sudo)
major=${VERSION%%.*}
upstream=${VERSION%%-*}
case "$(dpkg --print-architecture)" in
amd64) mirror=http://archive.ubuntu.com/ubuntu ;;
*) mirror=http://ports.ubuntu.com/ubuntu-ports ;;
esac

"${sudo[@]}" tee /etc/apt/sources.list.d/gcc-suite.sources > /dev/null <<EOF
Types: deb
URIs: $mirror
Suites: $SUITE
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
"${sudo[@]}" tee /etc/apt/preferences.d/gcc-suite > /dev/null <<EOF
Package: *
Pin: release n=$SUITE
Pin-Priority: -1

Package: src:gcc-$major
Pin: release n=$SUITE
Pin-Priority: 500
EOF

# The download runs under a time limit, as in .github/actions/apt-install:
# a mirror once sent files at a few kB/s. The limit never stops dpkg.
#
# The x86-64 runners turn on apt's amd64v3 variant, whose builds hold
# x86-64-v3 instructions. A static test binary linked against the amd64v3
# build of gcc 16 died of SIGILL on qemu's x86-64 model without BMI1. An
# empty APT::Architecture-Variants makes apt take the amd64 build, which
# runs on every x86-64 CPU.
apt=("${sudo[@]}" apt-get -y -q --no-install-recommends
  -o Acquire::Retries=3 -o Acquire::http::Timeout=30
  -o APT::Architecture-Variants=)
"${apt[@]}" update
for attempt in 1 2 3; do
  if timeout 300 "${apt[@]}" install --download-only "gcc-$major=$VERSION" "g++-$major=$VERSION"; then
    break
  fi
  if [ "$attempt" = 3 ]; then
    echo "install-gcc: the download did not finish in three attempts" >&2
    exit 1
  fi
  echo "install-gcc: attempt $attempt of the download stopped, trying again" >&2
done
"${apt[@]}" install "gcc-$major=$VERSION" "g++-$major=$VERSION"

# /usr/local/bin comes before /usr/bin in PATH on the runners, in the
# containers and in sudo's secure_path. The coverage job's gcovr runs gcov,
# which reads the notes that this gcc writes, so gcov moves with it.
for tool in gcc g++ cpp gcov gcov-dump gcov-tool gcc-ar gcc-nm gcc-ranlib; do
  "${sudo[@]}" ln -sf "/usr/bin/$tool-$major" "/usr/local/bin/$tool"
done
"${sudo[@]}" ln -sf "/usr/bin/gcc-$major" /usr/local/bin/cc
"${sudo[@]}" ln -sf "/usr/bin/g++-$major" /usr/local/bin/c++

# gcov takes no -dumpfullversion. The last word of its first line is the
# version. sed reads the whole output, so no tool stops on SIGPIPE.
for tool in gcc g++ cc c++ gcov; do
  got=$("$tool" --version | sed -n 1p)
  got=${got##* }
  if [ "$got" != "$upstream" ]; then
    echo "install-gcc: $(command -v "$tool") reports $got, and the pin is $upstream" >&2
    exit 1
  fi
done
gcc --version | sed -n 1p
