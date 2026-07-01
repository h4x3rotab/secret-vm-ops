#!/bin/bash

source secret-vm-global-env.sh
source secret-vm-keygen.sh
source secret-vm-generate-cert.sh
source utils.sh

setup_gkms_keyfile() {
    if [ "$KMS" != "GKMS" ]; then
        return 0
    fi

    if [ -e "$GKMS_KEY_FILE" ]; then
        return 0
    fi

    if [ -z "$GKMS_KEY" ]; then
        echo "'gkms_key' is missing from secret-vm.json"
        return 1
    fi

    echo "Creating GKMS keyfile at $GKMS_KEY_FILE..."
    echo "$GKMS_KEY" > "$GKMS_KEY_FILE"
    if [ $? -ne 0 ]; then
        echo "Failed to write GKMS keyfile"
        return 1
    fi
    chmod 400 "$GKMS_KEY_FILE" # Secure permissions
    return 0
}

setup_env() {
    echo "Setting up env..."

    if [ "$KMS" = "gramine" ]; then
        dstack-util show
    fi

    # print SecretVM version from /etc/os-release
    local vm_version=$(grep '^VERSION=' /etc/os-release | cut -d= -f2 | tr -d '"')
    echo "SecretVM version: $vm_version"
    
    # get random 32 bytes
    SEED=$(crypt-tool rand)
    if ! test_valid_hex_data "SEED"; then
        return 1
    fi

    # get attestation with this pubkey as report data
    echo "Getting initial attestation..."

    if [ "$KMS" = "gramine" ]; then
        local output=$(crypt-tool generate-gramine-key)
        local pubkey=$(echo "$output" | grep "Public Key:" | awk '{print $3}')
        TEMP_PRIVATE_KEY=$(echo "$output" | grep "Private Key:" | awk '{print $3}')
    else 
        # Derive the initial public key from the seed
        local pubkey=$(crypt-tool generate-key -s $SEED)
        if ! test_valid_hex_data "pubkey"; then
            return 1
        fi
    fi

    # Combine pubkey and VM_UID into report data
    local report_data="${pubkey}${VM_UID}"

    # Obtain TDX attestation using the combined report_data
    QUOTE=$(attest-tool attest "$report_data")
    if ! test_valid_hex_data "QUOTE"; then
        return 1
    fi

    COLLATERAL=$(curl -s -X POST https://pccs.scrtlabs.com/dcap-tools/quote-parse -H "Content-Type: application/json" -d "{\"quote\": \"$QUOTE\"}" | jq -r '.collateral')
    if ! test_valid_hex_data "COLLATERAL"; then
        return 1
    fi

    echo "Setting up env: Done."
}

setup_gpu() {
    echo "Setting up GPU..."
    nvidia-smi conf-compute -srs 1
    nvidia-ctk config --set nvidia-container-cli.no-cgroups --in-place
    echo "Setting up GPU: Done"
}

setup_docker() {
    echo "Setting up Docker..."

    systemctl stop docker.socket

    # setup docker config
    mkdir -p /etc/docker
    echo '{}' > /etc/docker/daemon.json
    test -n "$GPU_MODE" && nvidia-ctk runtime configure --runtime=docker
    jq ". + {\"data-root\": \"$SECRET_FS_MOUNT_POINT\"}" /etc/docker/daemon.json > tmp.json
    mv tmp.json /etc/docker/daemon.json

    # create docker working directory
    mkdir -p $DOCKER_WD
    cp $CONFIG_DIR/docker-compose.yaml $DOCKER_WD
    
    pushd $DOCKER_WD

    mkdir -p crypto
    pushd crypto
    # generate docker keypair and add pubkey to attestation
    if [ ! -e docker_public_key_ed25519.pem ]; then
        if ! generate_keypairs docker_private_key docker_public_key; then
            echo "Failed to generate docker keypairs"
            return 1
        fi
        mkdir -p /mnt/secure/keys
        mv docker_private_key*.pem /mnt/secure/keys
    fi
    popd

    mkdir -p usr
    pushd usr

    # dev override for contract address (only when DEBUG=true)
    if [ "${DEBUG,,}" = "true" ]; then
        local cfg_kms_addr
        cfg_kms_addr=$(jq -r '.kms_contract_address // empty' "$CONFIG_FILE")
        if [ -n "$cfg_kms_addr" ] && [ "$cfg_kms_addr" != "null" ]; then
            KMS_FLAGS+=(--contract "$cfg_kms_addr")
            echo "Using custom KMS contract address (dev): $cfg_kms_addr"
        fi
    fi

    # optional VM password
    local cfg_vm_password
    cfg_vm_password=$(jq -r '.vm_password // empty' "$CONFIG_FILE")
    if [ -n "$cfg_vm_password" ] && [ "$cfg_vm_password" != "null" ]; then
        KMS_FLAGS+=(--password "$cfg_vm_password")
    fi

    if [ "$KMS" = "GKMS" ]; then
        if ! setup_gkms_keyfile; then
            echo "Failed to setup GKMS keyfile. Aborting docker setup."
            return 1
        fi
    fi

    if [ "$KMS" = "GKMS" ]; then
        echo "Using GKMS to fetch env secrets..."
        local gkms_env_payload
        gkms_env_payload=$(gkms-guest -key "$GKMS_KEY_FILE" -vm-uid "$VM_UID" -secret SECRET_VM_ENV 2>&1)

        if [[ "$gkms_env_payload" == *"Failed to get secret"* ]]; then
            echo "No environment variables provided."
            rm -f .env
        elif [ -z "$gkms_env_payload" ]; then
            echo "No environment variables provided"
            rm -f .env
        else
            echo "$gkms_env_payload" > .env
        fi
    elif [ "$KMS" = "dstack" ]; then
        echo "Using DStack KMS to unlock env secrets..."
        if [ "$DSTACK_ENV" == "" ]; then
            echo "No environment variables provided"
            rm -f .env
        else
            local response=$(dstack_kms_get_appkey)
            local private_key=$(echo $response | jq -r '.env_crypt_key // empty')
            if [[ "$private_key" == "" ]]; then
                echo "Dstack KMS error: $response"
                return 1
            fi
            local env_response=$(crypt-tool decrypt-dstack-env --privkey $private_key --data $DSTACK_ENV)
            if ! echo "$env_response" | jq . > /dev/null 2>&1; then
                echo "ERROR: env is not a valid json"
                return 1
            fi
            echo $env_response | jq -r 'to_entries[] | "\(.key)=\(.value)"' > .env
        fi
    else
        echo "Using contract-based KMS to fetch env secrets..."
        # If service_id is present in CONFIG_FILE, use service-scoped env; otherwise use image-scoped env
        local configured_service_id
        configured_service_id=$(jq -r '.service_id // empty' "$CONFIG_FILE")

        local kms_env_json
        if [ -n "$configured_service_id" ] && [ "$configured_service_id" != "null" ]; then
            echo "Using service_id=$configured_service_id to fetch env secrets"
            kms_env_json=$(kms-query "${KMS_FLAGS[@]}" get_env_by_service "$configured_service_id" "$QUOTE" "$COLLATERAL")
        else
            echo "No service_id in config; fetching env secrets by image attestation"
            kms_env_json=$(kms-query "${KMS_FLAGS[@]}" get_env_by_image "$QUOTE" "$COLLATERAL")
        fi

        local encrypted=$(echo "$kms_env_json" | jq -r '.encrypted_secrets_plaintext // empty')
        local pubkey=$(echo "$kms_env_json"  | jq -r '.encryption_pub_key       // empty')

        # Attempt to decrypt and write to .env
        if test_valid_hex_data "encrypted" && test_valid_hex_data "pubkey"; then
            local hex_payload=$(crypt-tool decrypt -s "$SEED" -d "$encrypted" -p "$pubkey")
            if test_valid_hex_data "hex_payload"; then
                # Convert hex string to binary data
                local escaped=$(echo "$hex_payload" | sed 's/../\\x&/g')
                printf '%b' "$escaped" > .env
            else
                echo "Failed to decrypt environment variables"
            fi
        else
            echo "No environment variables provided"
            rm -f .env
        fi
    fi

    if [ "$KMS" = "GKMS" ]; then
        echo "Using GKMS to fetch docker credentials..."
        local gkms_docker_payload
        gkms_docker_payload=$(gkms-guest -key "$GKMS_KEY_FILE" -vm-uid "$VM_UID" -secret SECRET_VM_DOCKER_CREDENTIALS 2>&1)

        if [[ "$gkms_docker_payload" == *"Failed to get secret"* ]]; then
            echo "No docker credentials provided."
        elif [ -z "$gkms_docker_payload" ]; then
            echo "No docker credentials provided"
        else
            local docker_username=$(echo "$gkms_docker_payload" | jq -r '.username // empty')
            local docker_password=$(echo "$gkms_docker_payload" | jq -r '.password // empty')

            if [ -n "$docker_username" ] && [ -n "$docker_password" ]; then
                echo "Trying to log in to docker registry $DOCKER_REGISTRY..."
                if ! (echo "$docker_password" | docker login --username "$docker_username" --password-stdin $DOCKER_REGISTRY); then
                    echo "Trying to log in to docker registry $DOCKER_REGISTRY: Failed"
                else
                    echo "Trying to log in to docker registry $DOCKER_REGISTRY: Done"
                fi
            else
                echo "Failed to parse docker credentials from GKMS (expected JSON)"
            fi
        fi
    elif [ "$KMS" = "dstack" ]; then
        echo "Using DStack to fetch docker credentials from environment..."
        # If .env was created above (usr/.env), load it into environment
        if [ -f .env ]; then
            ALLOWED_VARS=" SECRET_VM_DOCKER_USERNAME SECRET_VM_DOCKER_PASSWORD "
            
            while IFS='=' read -r key value || [ -n "$key" ]; do
                key=$(echo "$key" | xargs)
                [[ -z "$key" || "$key" =~ ^# ]] && continue
                
                if [[ "$ALLOWED_VARS" == *" $key "* ]]; then
                    if [[ "$value" == \"*\" ]]; then
                        value="${value%\"}"
                        value="${value#\"}"
                    elif [[ "$value" == \'*\' ]]; then
                        value="${value%\'}"
                        value="${value#\'}"
                    fi
                    
                    export "$key=$value"
                fi
            done < .env
        fi

        local docker_username="${SECRET_VM_DOCKER_USERNAME:-}"
        local docker_password="${SECRET_VM_DOCKER_PASSWORD:-}"

        if [ -n "$docker_username" ] && [ -n "$docker_password" ] && [ "$docker_username" != "null" ] && [ "$docker_password" != "null" ]; then
            echo "Trying to log in to docker registry $DOCKER_REGISTRY..."
            if ! (echo "$docker_password" | docker login --username "$docker_username" --password-stdin $DOCKER_REGISTRY); then
                echo "Trying to log in to docker registry $DOCKER_REGISTRY: Failed"
            else
                echo "Trying to log in to docker registry $DOCKER_REGISTRY: Done"
            fi
        else
            echo "No docker credentials provided in environment variables"
        fi

    else
        echo "Using contract-based KMS to fetch docker credentials..."
        local kms_docker_credentials_json=$(kms-query "${KMS_FLAGS[@]}" get_docker_credentials_by_image "$QUOTE" "$COLLATERAL")
        local encrypted_username=$(echo "$kms_docker_credentials_json" | jq -r '.encrypted_username // empty')
        local encrypted_password=$(echo "$kms_docker_credentials_json" | jq -r '.encrypted_password // empty')
        local pubkey=$(echo "$kms_docker_credentials_json"  | jq -r '.encryption_pub_key       // empty')

        if test_valid_hex_data "encrypted_username" && test_valid_hex_data "pubkey" && test_valid_hex_data "encrypted_password"; then
            local hex_username=$(crypt-tool decrypt -s "$SEED" -d "$encrypted_username" -p "$pubkey")
            local hex_password=$(crypt-tool decrypt -s "$SEED" -d "$encrypted_password" -p "$pubkey")
            if test_valid_hex_data "hex_username" && test_valid_hex_data "hex_password"; then
                # Convert hex string to binary data
                local escaped_username=$(echo "$hex_username" | sed 's/../\\x&/g')
                local escaped_password=$(echo "$hex_password" | sed 's/../\\x&/g')
                local docker_username=$(printf '%b' "$escaped_username")
                local docker_password=$(printf '%b' "$escaped_password")

                echo "Trying to log in to docker registry $DOCKER_REGISTRY..."
                if ! (echo "$docker_password" | docker login --username "$docker_username" --password-stdin $DOCKER_REGISTRY); then
                    echo "Trying to log in to docker registry $DOCKER_REGISTRY: Failed"
                else
                    echo "Trying to log in to docker registry $DOCKER_REGISTRY: Done"
                fi
            else
                echo "Failed to decrypt docker credentials"
            fi
        else
            echo "No docker credentials provided"
        fi
    fi


    cp $CONFIG_DIR/docker-files.tar . 2>/dev/null && tar xkvf ./docker-files.tar 2>/dev/null || true
    popd

    # duplicate usr/.env to docker_wd to support env variables in docker-compose.yaml
    rm -f .env
    cp usr/.env . 2>/dev/null || true

    popd

    # start OPA server
    mkdir -p /var/www/html
    httpd -p 49152 -h /var/www/html/

    systemctl start docker.socket

    if ! docker plugin ls | grep opa-docker-authz 2>&1 >/dev/null; then
        docker plugin install --grant-all-permissions --alias opa-docker-authz ghcr.io/open-policy-agent/opa-docker-authz:v0.10 opa-args="-config-file /opa/config/opa-config.yaml"
        jq ". + {\"authorization-plugins\": [\"opa-docker-authz\"]}" /etc/docker/daemon.json > tmp.json
        mv tmp.json /etc/docker/daemon.json
        kill -HUP $(pidof dockerd)
    fi

    echo "Setting up Docker: Done."
}

write_system_info() {
    # Where to write system info
    local out="$SECRET_FS_MOUNT_POINT/system_info.json"

    # Detect environment
    local env="prod"
    if [ -e /usr/lib/systemd/system/getty@.service ]; then
        env="dev"
    fi

    # Build JSON from CONFIG_FILE, preserving types and including keys only if present
    if jq --arg env "$env" '
        { env: $env }
        + ( if has("service_id")   then { service_id: .service_id }   else {} end )
        + ( if has("private_mode") then { private_mode: .private_mode } else {} end )
        + ( if has("secretvm_dev_token") then { secretvm_dev_token: .secretvm_dev_token } else {} end )
        + ( if has("endpoints_mask")     then { endpoints_mask: .endpoints_mask }         else {} end )
        + ( if has("ita_keys")           then { ita_keys: .ita_keys }                     else {} end )
        + ( if has("enable_ita_jwt")     then { enable_ita_jwt: .enable_ita_jwt }         else {} end )
        + ( if has("enable_poc_jwt")     then { enable_poc_jwt: .enable_poc_jwt }         else {} end )
    ' "$CONFIG_FILE" > "$out"; then
        echo "system_info.json written to $out"
    else
        # Fallback: write env-only if CONFIG_FILE is missing or invalid
        jq -n --arg env "$env" '{ env: $env }' > "$out"
        echo "system_info.json (env-only) written to $out"
    fi
}

setup_secret_fs() {
    echo "Setting up encrypted filesystem..."
    if [ "$SECRET_FS_PERSISTENT" == false ]; then
        local password=$(crypt-tool rand)
        if ! test_valid_hex_data "password"; then
            return 1
        fi
    else
        if get_master_secret; then
            local password=$MASTER_SECRET
            echo "$MASTER_SECRET" > $SECRET_FS_MOUNT_POINT/master_secret.txt
        else
            echo "Couldn't get master secret: $G_ERROR"
            exit 1
        fi
    fi

    mount_secret_fs $password $SECRET_FS_DEVICE
    safe_remove_outdated
    attest-tool report > $SECRET_FS_MOUNT_POINT/self_report.txt

    # Write system_info.json file
    write_system_info

    echo "Setting up encrypted filesystem: Done."
}

safe_remove_outdated() {
    rm -f $PATH_ATTESTATION_GPU_1
    rm -f $PATH_ATTESTATION_GPU_2
    rm -f $PATH_ATTESTATION_TDX
}

# Get the master secret from kms contract, based on our attestation
get_master_secret() {
    echo "Getting master key..."

    if [ "$KMS" = "GKMS" ]; then
        echo "Using GKMS to fetch master secret..."
        if ! setup_gkms_keyfile; then
            G_ERROR="Failed to set up GKMS keyfile"
            return 1
        fi

        MASTER_SECRET=$(gkms-guest -key "$GKMS_KEY_FILE" -vm-uid "$VM_UID" -secret SECRET_VM_PASSPHRASE 2>&1)
        
        if [[ "$MASTER_SECRET" == *"Failed to get secret"* ]]; then
            G_ERROR="GKMS error: $MASTER_SECRET"
            return 1
        fi

        echo "Getting master key: Done."
        return 0
    elif [ "$KMS" = "dstack" ]; then
        echo "Using DStack KMS to fetch master secret..."
        local response=$(dstack_kms_get_appkey)
        MASTER_SECRET=$(echo $response | jq '.disk_crypt_key // empty')
        if [[ "$MASTER_SECRET" == "" ]]; then
            echo "Dstack KMS error: $response"
            return 1
        fi
        echo "Getting master key: Done."
        return 0
    elif [ "$KMS" = "gramine" ]; then
        echo "Using Gramine KMS to fetch master secret..."
        if [ -z "$GRAMINE_KMS_URL" ]; then
             G_ERROR="GRAMINE_KMS_URL is not set"
             return 1
        fi
        
        # Parse URL to get host and port
        local url="${GRAMINE_KMS_URL#*://}"
        local host="${url%%:*}"
        local port="${url#*:}"
        if [ "$host" = "$port" ]; then
            port=80
        else
            port="${port%%/*}"
        fi

        # Prepare JSON Request
        # Convert hex QUOTE string to a JSON array of integers: [1, 2, ...]
        local quote_json_array=""
        if command -v hexdump >/dev/null; then
             # printf escapes hex sequence, hexdump outputs decimals
             quote_json_array=$(printf "$(echo "$QUOTE" | sed 's/../\\x&/g')" | hexdump -v -e '/1 "%u,"' | sed 's/,$//')
        else
             G_ERROR="Missing hexdump for data conversion"
             return 1
        fi
        
        local json_payload="{\"quote\":[$quote_json_array]}"
        local len=${#json_payload}

        # Connect to KMS
        # Open TCP connection on file descriptor 3
        if ! exec 3<> /dev/tcp/"$host"/"$port"; then
            G_ERROR="Failed to connect to $host:$port"
            return 1
        fi

        # Send Request
        # Send 4-byte big-endian length of the JSON payload
        local b1=$(( (len >> 24) & 0xFF ))
        local b2=$(( (len >> 16) & 0xFF ))
        local b3=$(( (len >> 8) & 0xFF ))
        local b4=$(( len & 0xFF ))
        printf "\\x$(printf %02x $b1)\\x$(printf %02x $b2)\\x$(printf %02x $b3)\\x$(printf %02x $b4)" >&3
        
        # Send JSON payload
        echo -n "$json_payload" >&3

        # Receive Response
        # Read 4-byte big-endian length
        local len_hex=$(dd bs=4 count=1 <&3 2>/dev/null | od -An -v -t x1 | tr -d ' \n')
        if [ -z "$len_hex" ]; then
             G_ERROR="Empty response from KMS"
             exec 3<&-
             return 1
        fi
        local resp_len=$(( 0x$len_hex ))
        
        # Read Response Body
        local resp_body=$(dd bs=1 count=$resp_len <&3 2>/dev/null)
        exec 3<&- # Close connection

        # Parse and Verify
        local enc_key_json=$(echo "$resp_body" | jq -r '.encrypted_key[]')
        local prov_quote_json=$(echo "$resp_body" | jq -r '.provider_quote[]')

        local temp_key_bin="/tmp/enc_key_$$.bin"
        local temp_quote_bin="/tmp/prov_quote_$$.bin"

        # Use LC_ALL=C to prevent awk from interpreting input as special locale chars
        local hex_key=$(echo "$enc_key_json" | LC_ALL=C awk '{printf "%02x", $1}')
        local hex_quote=$(echo "$prov_quote_json" | LC_ALL=C awk '{printf "%02x", $1}')
        
        local escaped_key=$(echo "$hex_key" | sed 's/../\\x&/g')
        local escaped_quote=$(echo "$hex_quote" | sed 's/../\\x&/g')
        printf "$escaped_key" > "$temp_key_bin"
        printf "$escaped_quote" > "$temp_quote_bin"

        # Calculate SHA256 of encrypted key
        local calc_hash=$(sha256sum "$temp_key_bin" | awk '{print $1}')
        
        # Extract report data from provider quote
        # Report data is 64 bytes at offset 368 (Header 48 + Body offset 320)
        # We verify against the first 32 bytes
        local stored_hash=$(dd if="$temp_quote_bin" bs=1 skip=368 count=32 2>/dev/null | od -An -v -t x1 | tr -d ' \n')
        
        rm -f "$temp_key_bin" "$temp_quote_bin"
        
        if [ "$calc_hash" != "$stored_hash" ]; then
             G_ERROR="Hash verification failed. Calc: $calc_hash, Stored: $stored_hash"
             return 1
        fi

        # Decrypt
        # Extract encryption_pubkey from QUOTE (first 32 bytes of report data)
        local encryption_pubkey=${QUOTE:1136:64}
        
        MASTER_SECRET=$(crypt-tool decrypt-gramine-key -k "$TEMP_PRIVATE_KEY" -d "$hex_key")
            
        if [ $? -ne 0 ] || ! test_valid_hex_data "MASTER_SECRET"; then
             G_ERROR="Decryption of master secret failed"
             return 1
        fi
        
        echo "Getting master key: Done."
        return 0
    fi
    
    echo "Using contract-based KMS to fetch master secret..."

    # Read optional service ID from configuration
    local configured_service_id
    configured_service_id=$(jq -r '.service_id // empty' "$CONFIG_FILE")

    # ---- Build common KMS flags once ----
    local KMS_FLAGS=()

    if [ "${DEBUG,,}" = "true" ]; then
        local cfg_kms_addr
        cfg_kms_addr=$(jq -r '.kms_contract_address // empty' "$CONFIG_FILE")
        if [ -n "$cfg_kms_addr" ] && [ "$cfg_kms_addr" != "null" ]; then
            KMS_FLAGS+=(--contract "$cfg_kms_addr")
            echo "Using custom KMS contract address (dev): $cfg_kms_addr"
        fi
    fi

    local cfg_vm_password
    cfg_vm_password=$(jq -r '.vm_password // empty' "$CONFIG_FILE")
    if [ -n "$cfg_vm_password" ] && [ "$cfg_vm_password" != "null" ]; then
        KMS_FLAGS+=(--password "$cfg_vm_password")
    fi

    # ---- Query KMS for master secret ----
    local kms_res
    if [ -n "$configured_service_id" ] && [ "$configured_service_id" != "null" ]; then
        # If service_id is defined, fetch the secret for that service
        echo "Using service_id=$configured_service_id to fetch master secret"
        kms_res=$(kms-query "${KMS_FLAGS[@]}" get_secret_key "$configured_service_id" "$QUOTE" "$COLLATERAL")
    else
        # Otherwise, use image-based attestation to retrieve secret
        echo "No service_id in config; fetching master secret by image attestation"
        kms_res=$(kms-query "${KMS_FLAGS[@]}" get_secret_key_by_image "$QUOTE" "$COLLATERAL")
    fi

    # Attempt to extract error message from the KMS response
    local error_message
    error_message=$(echo "$kms_res" | jq -r '.message // empty')
    
    # Extract the encrypted secret
    local encrypted_secret
    encrypted_secret=$(echo "$kms_res" | jq -r '.encrypted_secret_key // empty')
    if ! test_valid_hex_data "encrypted_secret"; then
        # If we have a KMS-provided error message, show it
        if [ -n "$error_message" ]; then
            G_ERROR="KMS error: $error_message"
        else
            G_ERROR="Failed to retrieve encrypted_secret from KMS response"
        fi
        return 1
    fi

    # Extract the encryption public key
    local encryption_pubkey
    encryption_pubkey=$(echo "$kms_res" | jq -r '.encryption_pub_key // empty')
    if ! test_valid_hex_data "encryption_pubkey"; then
        if [ -n "$error_message" ]; then
            G_ERROR="KMS error: $error_message"
        else
            G_ERROR="Failed to retrieve encryption_pubkey from KMS response"
        fi
        return 1
    fi

    # Decrypt the master secret using our seed and the returned public key
    MASTER_SECRET=$(crypt-tool decrypt \
        -s "$SEED" \
        -d "$encrypted_secret" \
        -p "$encryption_pubkey")
    if ! test_valid_hex_data "MASTER_SECRET"; then
        G_ERROR="Decryption of master secret failed"
        return 1
    fi

    echo "Getting master key: Done."
    return 0
}

run_check() {
    local condition=$1
    local error_message=$2
    local filename="$3"

    local json_content=$(cat "$filename")
    
    if ! echo "$json_content" | jq -e "$condition" > /dev/null; then
        echo "Validation Error: $error_message"
        return 1
    fi
    return 0
}

validate_encrypted_fs_header() {
    local filename="$1"
    if [[ ! -r "$filename" ]]; then
        echo "File not found or not readable: $filename"
        return 1
    fi

    run_check '(.keyslots | length) == 1' "Expected 1 keyslot" header.json || return 1
    run_check '.keyslots."0".type == "luks2"' "Expected luks2 keyslot" header.json || return 1
    run_check '.keyslots."0".area.encryption == "aes-xts-plain64"' "Expected aes-xts-plain64 encryption" header.json || return 1
    run_check '.keyslots."0".kdf.type == "argon2id"' "Expected argon2id kdf" header.json || return 1
    run_check '(.tokens | length) == 0' "Expected 0 tokens" header.json || return 1
    run_check '(.segments | length) == 1' "Expected 1 segment" header.json || return 1
    run_check '.segments."0".type == "crypt"' "Expected crypt segment" header.json || return 1
    run_check '.segments."0".encryption == "aes-xts-plain64"' "Expected aes-xts-plain64 encryption" header.json || return 1
    run_check '.segments."0" | (has("flags") | not) or (.flags | length == 0)' "Segment contains unexpected flags" header.json || return 1
    return 0
}

open_encrypted_fs() {
    local fs_passwd="$1"
    local fs_container_path="$2"

    echo "Opening encrypted file system..."
    rm -f /tmp/luks_header
    # Store header in confidential RAM fs
    if ! cryptsetup luksHeaderBackup --header-backup-file /tmp/luks_header $fs_container_path; then
        echo "Opening encrypted file system: luksHeaderBackup Failed."
        return 1
    fi
    # Dump JSON metadata header to a file
    if ! cryptsetup luksDump --type luks2 --dump-json-metadata /tmp/luks_header > header.json; then
        echo "Opening encrypted file system: luksDump Failed."
        return 1
    fi
    # Validate the header
    if ! validate_encrypted_fs_header header.json; then
        echo "Opening encrypted file system: Validation Failed."
        return 1
    fi
    rm -f header.json
    if ! echo -n $fs_passwd | cryptsetup luksOpen --type luks2 --header /tmp/luks_header $fs_container_path encrypted_volume; then
        echo "Opening encrypted file system: Failed."
        return 1
    fi
    return 0
}

mount_secret_fs() {
    local fs_passwd="$1"
    local fs_container_path="$2"

    echo "Opening existing encrypted file system..."
    if ! open_encrypted_fs $fs_passwd $fs_container_path; then
        echo "Creating encrypted file system..."
        echo -n $fs_passwd | cryptsetup luksFormat --type luks2 --pbkdf argon2id $fs_container_path
        if ! open_encrypted_fs $fs_passwd $fs_container_path; then
            echo "CRITICAL: Failed to create and/or open encrypted fs. Exiting..."
            exit 1
        fi
        mkfs.ext4 /dev/mapper/encrypted_volume
    fi

    echo "Mounting encrypted file system..."
    mkdir -p $SECRET_FS_MOUNT_POINT
    mount /dev/mapper/encrypted_volume $SECRET_FS_MOUNT_POINT

    # Auto-expand LUKS and ext4 if host disk was resized
    dev_sectors=$(blockdev --getsz "$fs_container_path")
    dm_sectors=$(blockdev --getsz /dev/mapper/encrypted_volume)
    if [ "$dev_sectors" -gt "$dm_sectors" ]; then
        echo -n "$fs_passwd" | cryptsetup resize encrypted_volume
        resize2fs /dev/mapper/encrypted_volume
    fi
}

generate_attestation() {
    local ssl_cert_path="$1"

    echo "Fetching fingerptint from SSL certificate..."
    local ssl_fingerprint=$(openssl x509 -in $ssl_cert_path -noout -fingerprint -sha256 | awk -F= '{gsub(":", "", $2); print $2}')

    if ! test_valid_hex_data "ssl_fingerprint"; then
        return 1
    fi

    safe_remove_outdated

    echo "SSL certificate fingerprint: $ssl_fingerprint"
    local report_data="${ssl_fingerprint}"

    if [ -n "$GPU_MODE" ]; then
        # get random 32 bytes
        local gpu_nonce=$(crypt-tool rand)
        if ! test_valid_hex_data "gpu_nonce"; then
            return 1
        fi

        gpu-attest secret-vm $gpu_nonce $PATH_ATTESTATION_GPU_1 $PATH_ATTESTATION_GPU_2
        if [ ! -e $PATH_ATTESTATION_GPU_1 ] || [ ! -e $PATH_ATTESTATION_GPU_2 ]; then
            echo "GPU attestation not created"
            return 1
        fi
        echo "GPU attestation nonce: $gpu_nonce"
        report_data="${report_data}${gpu_nonce}"
    fi

    if [ ${#report_data} -gt 128 ]; then
        G_ERROR=$(echo "reportdata length: ${#report_data}")
        return 1
    fi

    local quote=$(attest-tool attest $report_data)
    if ! test_valid_hex_data "quote"; then
        return 1
    fi

    echo $quote > $PATH_ATTESTATION_TDX

    if [ "$TRUST_SERVER_URL" != "" ]; then
        echo "Getting JWT token from trust server..."

        local response=$(curl -X POST -s $TRUST_SERVER_URL/get_jwt \
                              -H "Content-Type: application/json" \
                              -d "{\"quote\":\"$quote\"}")
        if [ "$(echo $response | jq -r '.error')" != "" ]; then
            echo "$response"
        else
            local jwt=$(echo $response | jq -r '.jwt')
            echo $jwt > $SECRET_FS_MOUNT_POINT/poc_jwt.txt 
            echo "Success. Proof Of Cloud JWT Token: $jwt"
        fi
    fi

    echo "TDX attestation done"

    return 0
}

setup_crond() {
    mkdir -p /crontabs
    touch /crontabs/root
    crond
}

dstack_kms_get_appkey() {
    if [ "$DSTACK_KMS_URL" = "" ]; then
        echo "Error: dstack_kms_url is empty"
        return 1
    fi
    curl -s -k -X POST "$DSTACK_KMS_URL/prpc/GetTempCaCert" \
        -H "Content-Type: application/json" \
        -d '{}' > /tmp/temp_ca.json

    jq -r .temp_ca_cert /tmp/temp_ca.json > /tmp/ca.crt
    jq -r .temp_ca_key /tmp/temp_ca.json > /tmp/ca.key

    dstack-util gen-ra-cert \
        --ca-cert /tmp/ca.crt \
        --ca-key /tmp/ca.key \
        --cert-path /tmp/client.crt \
        --key-path /tmp/client.key

    local rootfs_hash=$(sha256sum /dev/sr0 | cut -f 1 -d ' ')
    local cpu_count=$(lscpu -J | jq -r '.lscpu[4].data')
    local memory_size=$(awk '/MemTotal/ {print $2 * 1024}' /proc/meminfo)

    curl -s -k \
        --cert /tmp/client.crt \
        --key /tmp/client.key \
        -X POST \
        "$DSTACK_KMS_URL/prpc/GetAppKey" \
        -H "Content-Type: application/json" \
        -d "{
            \"api_version\": 1, 
            \"vm_config\": \"{\\\"spec_version\\\":1,\\\"os_image_hash\\\":\\\"$rootfs_hash\\\",\\\"cpu_count\\\":$cpu_count,\\\"memory_size\\\":$memory_size,\\\"pci_hole64_size\\\":0,\\\"hugepages\\\":false,\\\"num_gpus\\\":0,\\\"num_nvswitches\\\":0,\\\"hotplug_off\\\":false}\"
        }"
}

schedule_certs_renewal() {
    local cron_job="0 0 * * * renew-certificates.sh"
    local temp_crontab=$(mktemp)

    crontab -l > "$temp_crontab"
    echo "$cron_job" >> "$temp_crontab"
    crontab "$temp_crontab"

    rm "$temp_crontab"
}

ensure_app_certificate() {
    if [ "${GENERATE_APP_CERT}" != "true" ]; then
        return 0
    fi
    if [ ! -e "$APP_CERT_PATH" ]; then
        generate_cert $APP_CERT_NAME "http" $APP_CERT_DIR $DOMAIN_NAME
    fi
}

app_certificate_needs_renewal() {
    [ "${GENERATE_APP_CERT}" == "true" ] || return 1
    [ ! -e "$APP_CERT_PATH" ] && return 0
    (( $(date +%s -d "$(openssl x509 -in $APP_CERT_PATH -enddate -noout -dateopt iso_8601 | cut -d '=' -f 2 | tr -d 'Z')") - $(date +%s) <= 604800 ))
}

finalize() {
    echo "Finalizing..."
    local attestation_cert_path="$1"

    # start signing server
    signing-server -port 49153 &

    renew-certificates.sh
    echo "Scheduling certs renewal..."
    schedule_certs_renewal
    echo "Scheduling certs renewal: Done"

    if [ "${GENERATE_APP_CERT}" == "true" ]; then
        if ! ensure_app_certificate; then
            return 1
        fi
        attestation_cert_path="$APP_CERT_PATH"
    fi
    generate_attestation $attestation_cert_path

    echo "Restarting loopback attestation REST server..."
    mkdir -p /run/systemd/system/secret-vm-attest-rest.service.d/
    cat <<EOF > /run/systemd/system/secret-vm-attest-rest.service.d/env.conf
[Service]
Environment="SECRETVM_REST_SERVER_IP=127.0.0.1"
Environment="SECRETVM_SECURE=false"
Environment="SECRETVM_ENDPOINTS_MASK=01000"
EnvironmentFile=-$SECRET_FS_MOUNT_POINT/ita.env
EOF

    rm -f $SECRET_FS_MOUNT_POINT/ita.env
    if [ -f "${DOCKER_WD}/.env" ]; then
        grep -E "^SECRETVM_ITA_KEYS=" "${DOCKER_WD}/.env" > $SECRET_FS_MOUNT_POINT/ita.env || true
    fi
    systemctl daemon-reload
    systemctl restart secret-vm-attest-rest
    echo "Restarting loopback attestation REST server: Done."

    if [ "${AUTOMATA_ENDPOINT}" != "" -a "${AUTOMATA_API_KEY}" != "" ]; then
        echo "Registering quote in automata..."
        local response=$(
            curl -s ${AUTOMATA_ENDPOINT}/${AUTOMATA_API_KEY} \
                -H 'Content-Type: application/json' \
                -d "{\"id\": 1,\"jsonrpc\": \"2.0\",\"method\": \"tee_verifyQuote\",\"params\": [\"0x$QUOTE\"]}"
        )
        if [ -n "$response" ]; then
            local txHash=$(echo $response | jq -r '.result.txHash')
            if [ "$txHash" == "null" ]; then
                echo "ERROR: Automata Attestation TX Hash is null"
                echo $response | jq '.error'
                echo "Registering quote in automata: Failed."
            else
                echo "Automata Attestation TX Hash: $txHash"
                echo "Registering quote in automata: Done."
            fi
        else
            echo "ERROR: Automata Attestation Response is empty"
            echo "Registering quote in automata: Failed."
        fi
    fi

    if [ "${ZKVERIFY_ENDPOINT}" != "" ]; then
        echo "Registering quote in zkVerify..."
        local response=$(cat $PATH_ATTESTATION_TDX | tr -d '\n' | jq -R -s '{"quote": .}' | curl -s -X POST ${ZKVERIFY_ENDPOINT}/prove -d @- -H "Content-Type: application/json")
        if [ -n "$response" ]; then
            local taskId=$(echo $response | jq -r '.task_id')
            if [ "$taskId" == "null" ]; then
                local status=$(echo $response | jq -r '.status')
                if [[ "$status" == "Completed" ]]; then
                    local txHash=$(echo $status_response | jq -r '.data.tx_hash')
                    echo "zkVerify TX Hash: $txHash"
                    echo "Registering quote in zkVerify: Done."
                else
                    echo "ERROR: Unexpected error."
                    echo "Registering quote in zkVerify: Failed."
                fi
            else
                echo "zkVerify Task ID: $taskId"
                for i in $(seq 1 60); do
                    echo -n "$i: Verification status: "
                    local status_response=$(curl -s https://tee-verify.zkverify.io/status/$taskId)
                    local status=$(echo $status_response | jq -r '.status')
                    echo "$status"
                    if [[ "$status" == "Completed" ]]; then
                        local txHash=$(echo $status_response | jq -r '.data.tx_hash')
                        echo "zkVerify TX Hash: $txHash"
                        echo "Registering quote in zkVerify: Done."
                        break
                    else 
                        if [[ "$status" == "Failed" ]]; then
                            local error=$(echo $status_response | jq -r '.data.error')
                            echo "Registering quote in zkVerify failed: $error"
                            break
                        fi
                    fi
                    sleep 10
                done
            fi
        else
            echo "ERROR: zkVerify Response is empty"
            echo "Registering quote in zkVerify: Failed."
        fi
    fi

    setup_fluentbit

    if [ "${DEBUG,,}" = "true" ]; then
        echo "Setting up ssh public key"
        if [ ! -e "$SSH_PUBLIC_KEY" ]; then
            echo $SSH_PUBLIC_KEY >> /home/root/.ssh/authorized_keys
        fi
        echo "Setting up ssh public key: Done"
    fi

    umount $CONFIG_DIR

    echo "Finalizing: Done."

    return 0
}

rollback() {
    echo "Rollback to old certificates..."
    cd $CERT_DIR
    mv old/* .
    rm -rf old
    echo "Rollback to old certificates: Done"
}

renew_certificates() {
    echo "Renewing certificates..."
    local attestation_cert_path="$CERT_PATH"

    cd $CERT_DIR
    mkdir -p old
    mv secret_vm_* old/
    if ! generate_cert $CERT_NAME "cname" $CERT_DIR $DOMAIN_NAME; then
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
                rollback
                exit 1
                ;;
        esac
        if [ ! -e $CONFIG_DIR/fallback_certs/$domain ]; then
            echo "No such directory: config/$domain"
            rollback
            exit 1
        fi
        cp $CONFIG_DIR/fallback_certs/$domain/cert.pem ${CERT_DIR}/${CERT_NAME}_cert.pem || {
            echo "ERROR: Failed to copy certificate file";
            rollback
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/chain.pem ${CERT_DIR}/${CERT_NAME}_chain.pem || {
            echo "ERROR: Failed to copy chain file";
            rollback
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/fullchain.pem ${CERT_DIR}/${CERT_NAME}_fullchain.pem || {
            echo "ERROR: Failed to copy fullchain file";
            rollback
            exit 1
        }
        cp $CONFIG_DIR/fallback_certs/$domain/privkey.pem ${CERT_DIR}/${CERT_NAME}_private.pem || {
            echo "ERROR: Failed to copy private key file";
            rollback
            exit 1
        }
        echo "Using fallback certificate for $domain"
    fi

    if [ "${GENERATE_APP_CERT}" == "true" ]; then
        if app_certificate_needs_renewal && ! generate_cert $APP_CERT_NAME "cname" $APP_CERT_DIR $DOMAIN_NAME; then
            rollback
            exit 1
        fi
        attestation_cert_path="$APP_CERT_PATH"
    fi

    rm -rf $CERT_DIR/old

    generate_attestation $attestation_cert_path
    echo "Renewing certificates: Done"
}

setup_fluentbit() {
    echo "Setting up fluent-bit..."
    if [ -f "${DOCKER_WD}/.env" ]; then
        ALLOWED_VARS=" SECRET_VM_LFWD_HOST SECRET_VM_LFWD_PORT SECRET_VM_LFWD_URI SECRET_VM_LFWD_TLS SECRET_VM_LFWD_HTTP_USER SECRET_VM_LFWD_HTTP_PASSWD "
      
        while IFS='=' read -r key value || [ -n "$key" ]; do
            key=$(echo "$key" | xargs)
            [[ -z "$key" || "$key" =~ ^# ]] && continue
          
            if [[ "$ALLOWED_VARS" == *" $key "* ]]; then
                if [[ "$value" == \"*\" ]]; then
                    value="${value%\"}"
                    value="${value#\"}"
                elif [[ "$value" == \'*\' ]]; then
                    value="${value%\'}"
                    value="${value#\'}"
                fi
                export "$key=$value"
            fi
        done < "${DOCKER_WD}/.env"
    else
      echo ".env file not found, skipping fluent-bit setup"
      return
    fi

    if [ -z "${SECRET_VM_LFWD_HOST}" ] || [ -z "${SECRET_VM_LFWD_PORT}" ]; then
      echo "Mandatory variables SECRET_VM_LFWD_HOST and SECRET_VM_LFWD_PORT are not set, skipping fluent-bit setup"
      return
    fi

    echo "Generating fluent-bit.yaml..."

    cat > "/etc/fluent-bit.yaml" << EOF
service:
  flush: 5
  log_level: info

pipeline:
  inputs:
    - name: systemd
      tag: host.journald
      read_from_tail: false

    - name: tail
      tag: docker_logs
      path: /mnt/secure/containers/*/*.log
      path_key: filepath
      skip_empty_lines: true
      docker_mode: true
      read_from_head: true

  filters:
    - name: grep
      match: "host.journald"
      regex: _SYSTEMD_UNIT secret-vm

  outputs:
    - name: http
      match: "*"
      host: "${SECRET_VM_LFWD_HOST}"
      port: ${SECRET_VM_LFWD_PORT}
      uri: "${SECRET_VM_LFWD_URI:-/insert/jsonline?_stream_fields=stream&_msg_field=MESSAGE&_time_field=date}"
      format: json_lines
      json_date_key: time
EOF

    if [ -n "${SECRET_VM_LFWD_TLS}" ]; then
      cat >> "/etc/fluent-bit.yaml" << EOF
      tls: on
      tls.verify: true
EOF
    fi

    if [ -n "${SECRET_VM_LFWD_HTTP_USER}" ] && [ -n "${SECRET_VM_LFWD_HTTP_PASSWD}" ]; then
      cat >> "/etc/fluent-bit.yaml" << EOF
      http_user: ${SECRET_VM_LFWD_HTTP_USER}
      http_passwd: ${SECRET_VM_LFWD_HTTP_PASSWD}
EOF
    fi

    fluent-bit -c /etc/fluent-bit.yaml -q -d

    echo "Setting up fluent-bit: Done."
}
