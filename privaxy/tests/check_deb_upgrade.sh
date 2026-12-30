#!/usr/bin/env bash
# Exercise dpkg's actual maintainer-script order in a disposable installation.
set -euo pipefail
package=$(realpath "${1:?expected the native .deb}")
docker run --rm --network none -i \
    --mount "type=bind,src=$package,dst=/privaxy.deb,readonly" \
    debian:trixie-slim sh -se <<'CONTAINER'
# A first install can encounter a directory provisioned by an administrator.
mkdir -m 0755 /etc/privaxy
touch /etc/privaxy/admin-file
chmod 0600 /etc/privaxy/admin-file
dpkg -i /privaxy.deb
test "$(stat -c %U:%G:%a /etc/privaxy)" = privaxy:privaxy:700
test "$(stat -c %U:%G:%a /etc/privaxy/admin-file)" = root:root:600
su -s /bin/sh privaxy -c 'printf "existing state" > /etc/privaxy/marker'
chmod 0600 /etc/privaxy/marker
chmod 0750 /etc/privaxy

# Model the local groups used for a shared control socket and TLS material.
groupadd -r proxy-admin
groupadd -r fixture-tls
usermod -a -G proxy-admin,fixture-tls privaxy
touch /tmp/fixture-key
chgrp fixture-tls /tmp/fixture-key
chmod 0640 /tmp/fixture-key
identity=$(id privaxy)

# Simulate the destructive part of the previous postrm. dpkg calls this
# *after* the incoming preinst, before the new postinst can run.
simulate_legacy_postrm() {
    cat > /var/lib/dpkg/info/privaxy.postrm <<'LEGACY'
# !/bin/sh
if id -u privaxy >/dev/null 2>&1; then
    userdel privaxy
    rm -rf /etc/privaxy
fi
LEGACY
}

simulate_legacy_postrm
for step in legacy current; do
    dpkg -i /privaxy.deb
    test "$(id privaxy)" = "$identity"
    su -s /bin/sh privaxy -c 'test -r /tmp/fixture-key'
    test "$(stat -c %U:%G:%a /etc/privaxy)" = privaxy:privaxy:750
    test "$(stat -c %U:%G:%a /etc/privaxy/marker)" = privaxy:privaxy:600
    test "$(cat /etc/privaxy/marker)" = 'existing state'
    test ! -e /etc/.privaxy-upgrade
    test -f /lib/systemd/system/privaxy.service
    /usr/bin/privaxy --version
done
dpkg --remove privaxy
test -f /etc/privaxy/marker
dpkg --purge privaxy
test ! -e /etc/privaxy

# A purge before postinst runs must also forget the staged identity.
dpkg -i /privaxy.deb
printf 'old state' > /etc/privaxy/marker
simulate_legacy_postrm
dpkg --unpack /privaxy.deb
test -f /etc/.privaxy-upgrade/configuration/marker
dpkg --purge privaxy
test ! -e /etc/.privaxy-upgrade
dpkg -i /privaxy.deb
test ! -e /etc/privaxy/marker
test "$(stat -c %U:%G:%a /etc/privaxy)" = privaxy:privaxy:700
CONTAINER
