#!/bin/bash

SUPPORTED_ALGORITHMS=("ed25519" "secp256k1")

generate_keypairs() {
    local private_key_file_prefix="$1"
    local public_key_file_prefix="$2"

    for algorithm in ${SUPPORTED_ALGORITHMS[@]}; do
        echo "Generating keypair for algorithm: $algorithm..."

        local private_key_file=${private_key_file_prefix}_${algorithm}.pem
        local public_key_file=${public_key_file_prefix}_${algorithm}.pem

        case "$algorithm" in
            "ed25519")
                openssl genpkey -algorithm ed25519 -out "$private_key_file"
                openssl pkey -in "$private_key_file" -pubout -out "$public_key_file"
                local docker_public_key_hex=$(openssl pkey -in "$private_key_file" -pubout -outform DER | tail -c 32 | hexdump -e '32/1 "%02x"')
                ;;
            "secp256k1")
                openssl ecparam -name secp256k1 -genkey -noout -out "$private_key_file"
                openssl ec -in "$private_key_file" -pubout -out "$public_key_file"
                local docker_public_key_hex=$(openssl pkey -in "$private_key_file" -pubout -outform DER | tail -c 64 | hexdump -e '64/1 "%02x"')
                ;;
        esac

        if [ -f "$private_key_file" ] && [ -f "$public_key_file" ]; then
            echo "Successfully generated keypair for $algorithm"
        else
            echo "Error: Key files were not created as expected for $algorithm."
            return 1
        fi

        if ! test_valid_hex_data "docker_public_key_hex"; then
            if [ -n "$error_message" ]; then
                echo "Error: $error_message"
            else
                echo "Failed to extract docker public key"
            fi
            return 1
        fi
        snpguest report report.bin <(generate_amd_report_data $docker_public_key_hex)
        local quote=$(bin_file_to_b64_string report.bin)
        rm report.bin
        if ! test_valid_hex_data "quote"; then
            return 1
        fi
        echo $quote > ${PATH_ATTESTATION_DOCKER_PREFIX}_${algorithm}.txt

        echo "Generating keypair for algorithm: $algorithm: Done"
    done
}
