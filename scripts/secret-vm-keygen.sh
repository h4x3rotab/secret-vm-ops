#!/bin/bash

generate_keypair() {
    local algorithm_input="$1"
    local private_key_file="$2"
    local public_key_file="$3"

    local algorithm_normalized=$(echo "$algorithm_input" | tr '[:upper:]' '[:lower:]')

    echo "Generating keypair for algorithm: $algorithm_normalized)..."

    case "$algorithm_normalized" in
        "ed25519")
            openssl genpkey -algorithm ed25519 -out "$private_key_file"
            openssl pkey -in "$private_key_file" -pubout -out "$public_key_file"
            DOCKER_PUBLIC_KEY_HEX=$(openssl pkey -in "$private_key_file" -pubout -outform DER | tail -c 32 | hexdump -e '32/1 "%02x"')
            ;;
        "secp256k1")
            openssl ecparam -name secp256k1 -genkey -noout -out "$private_key_file"
            openssl ec -in "$private_key_file" -pubout -out "$public_key_file"
            DOCKER_PUBLIC_KEY_HEX=$(openssl pkey -in "$private_key_file" -pubout -outform DER | tail -c 64 | hexdump -e '64/1 "%02x"')
            ;;
        *)
            echo "Error: Unsupported keypair algorithm '$algorithm_input'."
            echo "Supported algorithms are 'ed25519' and 'secp256k1'."
            return 1
            ;;
    esac

    if [ -f "$private_key_file" ] && [ -f "$public_key_file" ]; then
        echo "Successfully generated keypair"
        return 0
    else
        echo "Error: Key files were not created as expected."
        return 1
    fi
}
