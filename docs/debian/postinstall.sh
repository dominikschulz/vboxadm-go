#!/bin/bash
# Exit on error
set -e

mkdir -p /etc/vboxadm /var/lib/vboxadm

# Restrict permissions before generating any key material
chown -R root:vboxadm /etc/vboxadm
chmod 750 /etc/vboxadm
if [ -f /etc/vboxadm/config.yml ]; then
    chmod 640 /etc/vboxadm/config.yml
fi

# Ensure the config has a valid encryption key under a restrictive umask
umask 027
/usr/bin/vboxadm-cli ensure-key
chown root:vboxadm /etc/vboxadm/config.yml
chmod 640 /etc/vboxadm/config.yml

# Ensure writable state directory for OIDC signing key and runtime state
chown -R vboxadm:vboxadm /var/lib/vboxadm
chmod 750 /var/lib/vboxadm

# Reload systemd and enable services when systemd is active
if [ -d /run/systemd/system ]; then
    echo "Reloading systemd daemon..."
    systemctl daemon-reload || true

    echo "Enabling services..."
    systemctl enable vboxadm.service || true
    systemctl enable vboxadm-autodiscovery.service || true
    systemctl enable vboxadm-cleanup.timer || true

    if [ "$1" = "configure" ]; then
        echo "Starting services..."
        systemctl try-restart vboxadm.service || true
        systemctl try-restart vboxadm-autodiscovery.service || true
    fi
fi

exit 0
