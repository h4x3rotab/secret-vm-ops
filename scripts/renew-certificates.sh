#!/bin/bash

source secret-vm-functions.sh

echo "Checking if certificates need to be renewed..."
if (( $(date +%s -d "$(openssl x509 -in $CERT_DIR/secret_vm_cert.pem -enddate -noout -dateopt iso_8601 | cut -d '=' -f 2 | tr -d 'Z')") - $(date +%s) <= 604800 )) || app_certificate_needs_renewal; then
    DID_WE_MOUNT=0
    if ! mountpoint -q "$CONFIG_DIR"; then
	mount -t 9p -o trans=virtio guest_config "$CONFIG_DIR" -oversion=9p2000.L
	DID_WE_MOUNT=1
    fi
    renew_certificates
    if [ "$DID_WE_MOUNT" -eq 1 ]; then
	umount "$CONFIG_DIR"
    fi
fi
