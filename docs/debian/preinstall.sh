#!/bin/bash
# Exit on error
set -e

if ! getent group vboxadm >/dev/null 2>&1; then
    echo "Creating group 'vboxadm'"
    addgroup --system vboxadm
fi

if ! id -u vboxadm >/dev/null 2>&1; then
    echo "Creating user 'vboxadm'"
    adduser --system --ingroup vboxadm --no-create-home --home /var/lib/vboxadm \
        --gecos "VBoxAdm Service User" --disabled-password --shell /bin/false \
        vboxadm
fi

exit 0
