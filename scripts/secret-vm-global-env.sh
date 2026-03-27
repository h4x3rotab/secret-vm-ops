#!/bin/bash

if command -v nvidia-smi; then
    GPU_MODE=1
fi

CONFIG_DIR=/mnt/config
CONFIG_FILE=$CONFIG_DIR/secret-vm.json

SSH_PUBLIC_KEY=$(jq -r '.ssh_public_key' $CONFIG_FILE)

IP_ADDR=$(jq -r '.ip_addr' $CONFIG_FILE)

ZEROSSL_API_KEY=$(jq -r '.zerossl_api_key' $CONFIG_FILE)

CLOUDFLARE_API_KEY=$(jq -r '.cloudflare_api_key // empty' $CONFIG_FILE)
POWERDNS_API_KEY=$(jq -r '.powerdns_api_key' $CONFIG_FILE)
POWERDNS_CREDENTIALS=$(jq -r '.powerdns_credentials' $CONFIG_FILE)

AUTOMATA_API_KEY=$(jq -r '.automata_api_key' $CONFIG_FILE)
AUTOMATA_ENDPOINT=$(jq -r '.automata_endpoint' $CONFIG_FILE)

ZKVERIFY_ENDPOINT=$(jq -r '.zkverify_endpoint' $CONFIG_FILE)

DOCKER_REGISTRY=$(jq -r '.docker_registry // empty' $CONFIG_FILE)

GENERATE_APP_CERT=$(jq -r '.generate_app_cert // empty' $CONFIG_FILE)

SECRET_FS_PERSISTENT=$(jq -r '.secret_fs_persistent' $CONFIG_FILE)

SECRET_FS_MOUNT_POINT=/mnt/secure
SECRET_FS_DEVICE=$(jq -r '.fs_device // "/dev/vda"' $CONFIG_FILE)
DOCKER_WD=$SECRET_FS_MOUNT_POINT/docker_wd

APP_CERT_DIR=$SECRET_FS_MOUNT_POINT/app_cert
APP_CERT_NAME=secret_vm_app
APP_CERT_PATH=$APP_CERT_DIR/"$APP_CERT_NAME"_cert.pem

CERT_DIR=$SECRET_FS_MOUNT_POINT/cert
CERT_NAME=secret_vm
CERT_PATH=$CERT_DIR/"$CERT_NAME"_cert.pem
DOMAIN_NAME=$(jq -r '.domain_name' $CONFIG_FILE)

# Read the VM unique identifier from configuration
VM_UID=$(jq -r '.vm_uid' $CONFIG_FILE)

# KMS configuration
KMS=$(jq -r '.KMS // "contract"' $CONFIG_FILE) # Default to 'contract'
GKMS_KEY=$(jq -r '.gkms_key // empty' $CONFIG_FILE)
GKMS_KEY_FILE=/tmp/gkms_key.json
GRAMINE_KMS_URL=$(jq -r '.gramine_kms_url // empty' $CONFIG_FILE)
DSTACK_KMS_URL=$(jq -r '.dstack_kms_url // empty' $CONFIG_FILE)
DSTACK_ENV=$(jq -r '.dstack_env // empty' $CONFIG_FILE)
# 20-byte (hex) application identifier used by dstack KMS on AMD.
# Operator sets this in secret-vm.json alongside dstack_kms_url.
DSTACK_APP_ID=$(jq -r '.dstack_app_id // empty' $CONFIG_FILE)

TRUST_SERVER_URL=$(jq -r '.trust_server_url // empty' $CONFIG_FILE)

PATH_ATTESTATION_SEV=$SECRET_FS_MOUNT_POINT/sev_attestation.txt
PATH_ATTESTATION_GPU_1=$SECRET_FS_MOUNT_POINT/gpu_attestation.txt
PATH_ATTESTATION_GPU_2=$SECRET_FS_MOUNT_POINT/gpu_attestation_token.txt

PATH_ATTESTATION_DOCKER_PREFIX=$DOCKER_WD/crypto/docker_attestation

KMS_SERVICE_ID=0

# the following variables will be set up during setup_env function call
G_ERROR=""
SEED=""
QUOTE=""
COLLATERAL=""
ASK_B64=""
VCEK_B64=""
TEMP_PRIVATE_KEY=""
