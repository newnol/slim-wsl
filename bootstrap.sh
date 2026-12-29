#!/bin/bash
set -eu
export LC_ALL=C.UTF-8
mkdir -p work
if [ $# = 0 ]; then set -- https://deb.debian.org/debian 'deb https://deb.debian.org/debian-security trixie-security main'; fi
exec "${MM:-mmdebstrap}" --variant=minbase --architectures=amd64 --include=sudo,ca-certificates,curl,nano,procps,iproute2,iputils-ping,less --aptopt='Acquire::Languages "none"' trixie work/core.tar "$@"
