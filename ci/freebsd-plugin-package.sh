#!/usr/bin/env bash
# Build the plugin package inside the running FreeBSD VM (ci/freebsd-vm.sh env
# applies): net/netflector at the commit ci/opnsense-plugin.env pins, built with
# the framework of the given opnsense/plugins branch, as that series packages it.
# The .pkg lands in /plugins/net/netflector/work/pkg/. The daemon must already be
# installed (plugins.mk resolves PLUGIN_DEPENDS via pkg).
set -euo pipefail

branch="$1"
HERE="$(dirname "$0")"
# shellcheck source=ci/opnsense-plugin.env
. "$HERE/opnsense-plugin.env"

"$HERE"/freebsd-vm.sh run 'pkg install -y git'
"$HERE"/freebsd-vm.sh run "git clone -q --depth 1 -b $branch https://github.com/opnsense/plugins /plugins"
# The branch carries its own net/netflector; removing it first keeps a file the pin
# dropped from surviving the checkout.
"$HERE"/freebsd-vm.sh run "
    cd /plugins
    git fetch -q --depth 1 $PLUGIN_REPO $PLUGIN_COMMIT
    rm -rf net/netflector
    git checkout -q FETCH_HEAD -- net/netflector
"
"$HERE"/freebsd-vm.sh run 'cd /plugins/net/netflector && make package'
"$HERE"/freebsd-vm.sh run 'find /plugins/net/netflector/work -name "*.pkg"'
