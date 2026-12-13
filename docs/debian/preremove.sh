#!/bin/bash
set -e

if [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then
    echo "Stopping and disabling services..."
    systemctl stop vboxadm.service || true
    systemctl stop vboxadm-autodiscovery.service || true
    systemctl stop vboxadm-cleanup.timer || true
    systemctl stop vboxadm-cleanup.service || true
    systemctl disable vboxadm.service || true
    systemctl disable vboxadm-autodiscovery.service || true
    systemctl disable vboxadm-cleanup.timer || true
fi

exit 0
