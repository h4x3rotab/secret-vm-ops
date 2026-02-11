#!/bin/bash

source secret-vm-global-env.sh

set -e

setup_network() {
    echo "Setting up network..."
    systemctl stop systemd-networkd
    local gateway=$(jq -r '.gateway' $CONFIG_FILE)
    echo "IP: $IP_ADDR"
    echo "GATEWAY: $gateway"
    sed -i "s%IP_ADDR_PLACEHOLDER%$IP_ADDR%" /usr/lib/systemd/network/10-enp.network
    sed -i "s%GATEWAY_PLACEHOLDER%$gateway%" /usr/lib/systemd/network/10-enp.network
    systemctl start systemd-networkd
    echo "Setting up network: Done."
}

setup_network
