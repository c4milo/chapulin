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
# A host that is not amd64 may hold amd64 as a foreign architecture. The
# ports mirror has no binary-amd64 index, and the suite's amd64 libraries
# must match the gcc version (gcc-16-base is Multi-Arch: same). So that
# host gets one source for its own architecture and one for amd64 from the
# archive mirror. An amd64 host gets the one source it always had.
native=$(dpkg --print-architecture)
second=
foreign=$(dpkg --print-foreign-architectures)
if [ "$native" != amd64 ] && [[ " ${foreign//$'\n'/ } " == *" amd64 "* ]]; then
  second=1
fi
packages=("gcc-$major=$VERSION" "g++-$major=$VERSION")
# apt otherwise keeps the amd64 libgcc-s1 of the updates suite, and the
# amd64 gcc-16-base of that version breaks the one that gcc needs.
[ -z "$second" ] || packages+=("gcc-$major-base:amd64=$VERSION" "libgcc-s1:amd64=$VERSION")
# The GitHub runners list their apt mirrors in /etc/apt/apt-mirrors.txt,
# and the first mirror of the list sits in the runner's own cloud. Once
# archive.ubuntu.com sent the 80 MB of the packages at 508 kB/s, and the
# step took 3.1 minutes. So the script takes the runner's list where it
# exists. apt tries the next mirror of the list when one fails.
if [ -f /etc/apt/apt-mirrors.txt ]; then
  mirror="mirror+file:/etc/apt/apt-mirrors.txt"
fi

if [ -z "$second" ]; then
  "${sudo[@]}" tee /etc/apt/sources.list.d/gcc-suite.sources > /dev/null <<EOF
Types: deb
URIs: $mirror
Suites: $SUITE
Components: main universe
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF
else
  "${sudo[@]}" tee /etc/apt/sources.list.d/gcc-suite.sources > /dev/null <<EOF2
Types: deb
URIs: $mirror
Suites: $SUITE
Components: main universe
Architectures: $native
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://archive.ubuntu.com/ubuntu
Suites: $SUITE
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF2
fi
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
# The x86-64 runners turn on apt's amd64v3 variant. Its gcc compiles for
# -march=x86-64-v3 by default, so every object it builds holds BMI and AVX2
# instructions, inside the kernels and outside them. An empty
# APT::Architecture-Variants makes apt take the amd64 build, whose default
# is -march=x86-64.
apt=("${sudo[@]}" apt-get -y -q --no-install-recommends
  -o Acquire::Retries=3 -o Acquire::http::Timeout=30
  -o APT::Architecture-Variants=)
# apt-get update fails when one source fails, and the runners carry sources
# outside Ubuntu's archive: packages.microsoft.com once answered 403. The
# install below reads the lists of Ubuntu's archive alone, and it fails when
# they are missing. So the script tries a failed update once more and then
# continues.
if ! "${apt[@]}" update; then
  sleep 10
  "${apt[@]}" update || echo "install-gcc: apt-get update failed, and the install reads the lists it has" >&2
fi
for attempt in 1 2 3; do
  if timeout 300 "${apt[@]}" install --download-only "${packages[@]}"; then
    break
  fi
  if [ "$attempt" = 3 ]; then
    echo "install-gcc: the download did not finish in three attempts" >&2
    exit 1
  fi
  echo "install-gcc: attempt $attempt of the download stopped, trying again" >&2
done
"${apt[@]}" install "${packages[@]}"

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
