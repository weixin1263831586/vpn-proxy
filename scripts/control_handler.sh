#!/bin/bash
# Fixed-action proxy control handler for a local (socket-activated) control API.
#
# Installed root-owned at /usr/local/libexec/rk-vpn-proxy-control-handler by
# install.sh.  A consumer such as the GMS Controller enables an
# `<unit>-vpn-proxy-control.socket` whose per-connection `.service` runs this
# file with StandardInput=socket/StandardOutput=socket.  Keeping the action
# list here means the Controller account needs no sudo and both sides cannot
# drift apart in command order.
#
# Ordering rules that must not change:
#   * start brings the firewall up before the proxy;
#   * stop never stops the firewall (it keeps the kill switch armed).
set -euo pipefail

IFS= read -r -t 2 -n 6 action || [[ -n ${action:-} ]]
case "$action" in
    start)
        /usr/bin/systemctl start rk-vpn-proxy-firewall.service >/dev/null
        /usr/bin/systemctl start rk-vpn-proxy.service >/dev/null
        ;;
    stop)
        /usr/bin/systemctl stop rk-vpn-proxy.service >/dev/null
        ;;
    *)
        printf 'rejected\n' >&2
        exit 2
        ;;
esac
printf 'OK\n'
