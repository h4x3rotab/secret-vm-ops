#!/bin/bash

source secret-vm-functions.sh

# the order is crucial
test -n "$GPU_MODE" && setup_gpu
setup_env
setup_secret_fs
setup_docker
setup_crond

if [ ! -e $CERT_PATH ]; then
    echo "SSL certificate not ready yet. Attempting to generate..."
    if ! generate_cert $CERT_NAME "http" $CERT_DIR $DOMAIN_NAME; then
        echo "Failed to generate certificate. Checking for fallback certificates..."
        case "$DOMAIN_NAME" in
            *".vm.scrtlabs.com")
                domain=vm.scrtlabs.com
                ;;
            *".vm.secretvm.com")
                domain=vm.secretvm.com
                ;;
            *)
                echo "No fallback certificates available for $DOMAIN_NAME"
                exit 1
                ;;
        esac
        if [ ! -e $CONFIG_DIR/fallback_certs/$domain ]; then
            echo "No such directory: config/$domain"
            exit 1
        fi
        cp $CONFIG_DIR/fallback_certs/$domain/cert.pem ${CERT_DIR}/${CERT_NAME}_cert.pem || {
            echo "ERROR: Failed to copy certificate file";
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/chain.pem ${CERT_DIR}/${CERT_NAME}_chain.pem || {
            echo "ERROR: Failed to copy chain file";
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/fullchain.pem ${CERT_DIR}/${CERT_NAME}_fullchain.pem || {
            echo "ERROR: Failed to copy fullchain file";
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/privkey.pem ${CERT_DIR}/${CERT_NAME}_private.pem || {
            echo "ERROR: Failed to copy private key file";
            exit 1
        }
        echo "Using fallback certificate for $domain"
    fi
fi

finalize $CERT_PATH
