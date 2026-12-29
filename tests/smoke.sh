#!/bin/bash
set -euo pipefail
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
tar --numeric-owner -xzf "$1" -C "$root"
test ! -e "$root/etc/resolv.conf"
grep -Fxq "defaultName=Slim-$2" "$root/etc/wsl-distribution.conf"
test -x "$root/usr/local/sbin/slim-first-boot"
test "$root/usr/local/bin/slim" -ef "$root/usr/local/sbin/slim-first-boot"
chroot "$root" /usr/local/bin/slim info | grep -F "($2)"
chroot "$root" /usr/local/bin/slim list | grep 'rust'
chroot "$root" /usr/local/bin/slim install rust --dry-run
chroot "$root" /usr/local/bin/slim clean | grep 'Preview only'
if chroot "$root" /usr/local/bin/slim install invalid --apply; then exit 1; fi
chroot "$root" visudo -c
chroot "$root" bash -ec 'test -z "$(dpkg --audit)"; ! getent passwd 1000; curl --version; useradd -m -U -u 1000 -G sudo -s /bin/bash demo; id demo'
case $2 in
 Dev) chroot "$root" node --version; chroot "$root" gcc --version;;
 AI) chroot "$root" python3 -c 'import numpy, scipy, sklearn';;
 Core) test ! -e "$root/usr/bin/git";;
 *) exit 1;;
esac
