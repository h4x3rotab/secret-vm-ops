#!/bin/bash

source secret-vm-functions.sh

echo "Checking if certificates need to be renewed..."
if (( $(date +%s -d "$(openssl x509 -in $CERT_DIR/secret_vm_cert.pem -enddate -noout -dateopt iso_8601 | cut -d '=' -f 2 | tr -d 'Z')") - $(date +%s) <= 604800 )); then
    mount -t 9p -o trans=virtio guest_config $CONFIG_DIR -oversion=9p2000.L
    renew_certificates
    umount $CONFIG_DIR
fi
