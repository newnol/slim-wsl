#!/bin/bash
set -euo pipefail
export LC_ALL=C.UTF-8
edition=${EDITION:-Core}
arch=$(dpkg --print-architecture)
case $arch in amd64|arm64) ;; *) exit 2;; esac
packages=sudo,ca-certificates,curl,nano,procps,iproute2,iputils-ping,less
case $edition in
  Core) ;;
  Dev) packages+=,git,openssh-client,build-essential,python3,python3-venv,nodejs,npm,ripgrep,jq ;;
  AI) packages+=,git,openssh-client,python3,python3-venv,python3-numpy,python3-scipy,python3-sklearn,jq ;;
  *) exit 2;;
esac
mkdir -p work
if [ $# = 0 ]; then set -- 'deb https://deb.debian.org/debian trixie main' 'deb https://deb.debian.org/debian trixie-updates main' 'deb https://deb.debian.org/debian-security trixie-security main'; fi
exec "${MM:-mmdebstrap}" --variant=minbase --architectures="$arch" --include="$packages" --aptopt='Acquire::Languages "none"' trixie "work/$edition-$arch.tar" "$@"
