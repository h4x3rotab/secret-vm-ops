#!/bin/bash
#==============================================================================
# Name: secret-vm-generate-cert.sh
# Description: Certificate generation script for SecretVM attestation service
# 
# This script performs the following operations:
# - Generates a deterministic master secret based on system UUID
# - Creates RSA private key using the master secret as seed
# - Generates Certificate Signing Request (CSR)
# - Creates self-signed certificate
#
# Usage: ./secret-vm-generate-cert.sh
# Output: private.key and cert.crt in current directory
#
# Note: For production use, ensure secure master secret generation
#==============================================================================

# Generates a Let's Encrypt signed certificate with private and public keys
#
# This function obtains a properly signed certificate from Let's Encrypt
# using certbot in standalone mode. The generated files are prefixed with the
# provided prefix argument and saved in PEM format.
#
# Args:
#   prefix: String to prepend to output filenames (e.g. "myapp" creates myapp_private.pem, etc.)
#   dest_dir: String to provide a destination location where to copy the generated
#           files to
#   domain: Domain name for the certificate (default: secretvm.scrtlabs.com)
#
# Outputs:
#   - {dest_dir}/{prefix}_private.pem: Private key file in PEM format
#   - {dest_dir}/{prefix}_cert.pem: Let's Encrypt signed X.509 certificate in PEM format
#   - {dest_dir}/{prefix}_public.pem: Public key extracted from the certificate in PEM format
#   - {dest_dir}/{prefix}_chain.pem: Certificate chain in PEM format
#
generate_cert_cleanup() {
    [ "$2" -a "$3" ] && \
        curl -s -X PATCH "https://powerdns.vm.$2/api/v1/servers/localhost/zones/vm.$2" \
            --header "X-API-Key: $POWERDNS_API_KEY" \
            --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
            --header "Content-Type: application/json" \
            --data-raw "{
              \"rrsets\": [
                {
                  \"name\": \"$3.\",
                  \"type\": \"CNAME\",
                  \"changetype\": \"DELETE\"
                }
              ]
            }"
    popd
    rm -rf $1
}

generate_cert() {
    local prefix="$1"
    local challenge="${2:-http}"
    local dest_dir="${3:-.}"  # Default to current directory if not specified
    local domain="${4:-secretvm.scrtlabs.com}"  # Domain name, with default

    if ! command -v openssl &> /dev/null; then
        echo "ERROR: openssl not found. Installing openssl..."
        if ! apt-get update && apt-get install -y openssl; then
            echo "ERROR: Failed to install openssl. Please install it manually."
            exit 1
        fi
    fi

    # Create directory for certificates if it doesn't exist
    mkdir -p "${dest_dir}" || {
        echo "ERROR: Failed to create destination directory ${dest_dir}"
        exit 1
    }

    # Create a temporary directory for processing files
    local temp_dir=$(mktemp -d) || {
        echo "ERROR: Failed to create temporary directory"
        return 1
    }
    
    pushd $temp_dir > /dev/null

    echo "Requesting ZeroSSL certificate for ${domain}"

    if ! openssl req \
        -new \
        -newkey ec \
        -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout ${prefix}_private.pem \
        -out ${prefix}.csr \
        -nodes \
        -subj "/CN=$domain"; then
        echo "ERROR: failed to generate private key and/or certificate request."
        generate_cert_cleanup $temp_dir
        return 1
    fi

    local cert_request_response=$(curl -s -X POST https://api.zerossl.com/certificates?access_key=$ZEROSSL_API_KEY \
        --data-urlencode certificate_csr@${prefix}.csr \
        -d certificate_domains=$domain)

    local cert_id=$(echo $cert_request_response | jq -r '.id')
    if [ "$challenge" = "cname" ]; then
        local challenge_p1=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".cname_validation_p1")
        local challenge_p2=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".cname_validation_p2")
        local sld=$(echo $domain | rev | cut -d '.' -f 1,2 | rev)

        curl -s -X PATCH "https://powerdns.vm.$sld/api/v1/servers/localhost/zones/vm.$sld" \
            --header "X-API-Key: $POWERDNS_API_KEY" \
            --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
            --header "Content-Type: application/json" \
            --data-raw "{
                \"rrsets\": [
                    {
                        \"name\": \"$challenge_p1.\",
                        \"type\": \"CNAME\",
                        \"ttl\": 3600,
                        \"changetype\": \"REPLACE\",
                        \"records\": [
                            {
                                \"content\": \"$challenge_p2.\",
                                \"disabled\": false
                            }
                        ]
                    }
                ]
            }"

        echo "CNAME Challenge: $challenge_p1 | $challenge_p2"

        for i in $(seq 1 60); do
            echo "Checking certificates status... Retry #$i"
            curl -s -X POST https://api.zerossl.com/certificates/$cert_id/challenges?access_key=$ZEROSSL_API_KEY -d validation_method=CNAME_CSR_HASH > /dev/null
            local certificates_response=$(curl -s https://api.zerossl.com/certificates/$cert_id/download/return?access_key=$ZEROSSL_API_KEY)
            (echo $certificates_response | jq -e '."certificate.crt"' > /dev/null) && break
            sleep 10
        done
    else
        local tmp_webroot="/tmp/zerossl_validation"
        local file_content=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_content[]")
        local url=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_url_http")
        local file_name=${url##*/}

        mkdir -p "$tmp_webroot/.well-known/pki-validation"
        echo -n "$file_content" > "$tmp_webroot/.well-known/pki-validation/$file_name"

        echo "Starting temporary httpd (port 80)..."
        httpd -f -p 80 -h "$tmp_webroot" &
        local httpd_pid=$!

        sleep 2

        for i in $(seq 1 60); do
            echo "Checking certificates status... Retry #$i"
            curl -s -X POST https://api.zerossl.com/certificates/$cert_id/challenges?access_key=$ZEROSSL_API_KEY -d validation_method=HTTP_CSR_HASH > /dev/null
            local certificates_response=$(curl -s https://api.zerossl.com/certificates/$cert_id/download/return?access_key=$ZEROSSL_API_KEY)
            (echo $certificates_response | jq -e '."certificate.crt"' > /dev/null) && break
            sleep 10
        done

        echo "Stopping temporary httpd..."
        kill "$httpd_pid"
        rm -rf "$tmp_webroot"
    fi

    if ! (echo $certificates_response | jq -e '."certificate.crt"' > /dev/null); then
        echo "ERROR: Certificate issuance failed"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    fi

    echo $certificates_response | jq -r '."certificate.crt"' > ${prefix}_cert.pem
    echo $certificates_response | jq -r '."ca_bundle.crt"' > ${prefix}_chain.pem
    cat ${prefix}_cert.pem ${prefix}_chain.pem > ${prefix}_fullchain.pem

    # Copy and rename all files to the PEM format with correct naming
    cp "${temp_dir}/${prefix}_private.pem" "${dest_dir}" || {
        echo "ERROR: Failed to copy private key file"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    }

    cp "${temp_dir}/${prefix}_cert.pem" "${dest_dir}" || {
        echo "ERROR: Failed to copy certificate file"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    }

    cp "${temp_dir}/${prefix}_chain.pem" "${dest_dir}" || {
        echo "ERROR: Failed to copy chain file"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    }

    cp "${temp_dir}/${prefix}_fullchain.pem" "${dest_dir}" || {
        echo "ERROR: Failed to copy fullchain file"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    }

    # Extract public key from the certificate
    if ! openssl x509 -pubkey -noout -in "${temp_dir}/${prefix}_cert.pem" > "${dest_dir}/${prefix}_public.pem"; then
        echo "ERROR: Failed to extract public key"
        generate_cert_cleanup $temp_dir $sld $challenge_p1
        return 1
    fi

    # Set appropriate permissions
    chmod 644 "${dest_dir}/${prefix}_private.pem" || {
        echo "WARNING: Failed to set permissions on private key file"
    }

    chmod 644 "${dest_dir}/${prefix}_cert.pem" "${dest_dir}/${prefix}_public.pem" \
             "${dest_dir}/${prefix}_chain.pem" "${dest_dir}/${prefix}_fullchain.pem" \
             "${dest_dir}/${prefix}_private.pem" || {
        echo "WARNING: Failed to set permissions on certificate files"
    }

    # Clean up
    generate_cert_cleanup $temp_dir $sld $challenge_p1

    echo "Certificate details:"
    openssl x509 -noout -text -in "${dest_dir}/${prefix}_cert.pem" | grep -E "Issuer:|Subject:|Not Before:|Not After:" || {
        echo "WARNING: Failed to display certificate details"
    }
}
