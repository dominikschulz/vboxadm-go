#!/bin/bash
set -e

if [ "$1" = "purge" ]; then
    echo "Purging user 'vboxadm' and group 'vboxadm'"
    if id -u vboxadm >/dev/null 2>&1; then
        deluser --system vboxadm
    fi
    if getent group vboxadm >/dev/null 2>&1; then
        delgroup --system vboxadm
    fi

    echo "Removing /etc/vboxadm"
    rm -rf /etc/vboxadm
fi

exit 0
