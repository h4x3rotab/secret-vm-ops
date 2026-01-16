#!/bin/bash

manage_powerdns_record() {
    local domain="$1"
    local name="$2"
    local type="$3"
    local content="$4"
    local action="$5" # DELETE or REPLACE

    local sld=$(echo "$domain" | rev | cut -d '.' -f 1,2 | rev)

    local http_code=$(curl -s -o /dev/null -w "%{http_code}" \
        -X PATCH "https://powerdns.vm.$sld/api/v1/servers/localhost/zones/vm.$sld" \
        --header "X-API-Key: $POWERDNS_API_KEY" \
        --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
        --header "Content-Type: application/json" \
        --data-raw "{
          \"rrsets\": [
            {
              \"name\": \"$name.\",
              \"type\": \"$type\",
              \"ttl\": 60,
              \"changetype\": \"$action\",
              \"records\": [
                {
                  \"content\": \"$content\",
                  \"disabled\": false
                }
              ]
            }
          ]
        }")

    if [[ "$http_code" =~ ^2 ]]; then
        return 0
    else
        return 1
    fi
}

cleanup_temp() {
    [ -d "$1" ] && rm -rf "$1"
}

generate_cert_zerossl() {
    local prefix="$1"
    local challenge="$2"
    local dest_dir="$3"
    local domain="$4"
    local temp_dir="$5"

    echo "Attempting ZeroSSL generation for ${domain}..."

    # Generate CSR
    if ! openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -keyout "${temp_dir}/${prefix}_private.pem" \
        -out "${temp_dir}/${prefix}.csr" \
        -nodes -subj "/CN=$domain"; then
        echo "ERROR: ZeroSSL CSR generation failed."
        return 1
    fi

    # Request Cert
    local cert_request_response=$(curl -s -X POST "https://api.zerossl.com/certificates?access_key=$ZEROSSL_API_KEY" \
        --data-urlencode certificate_csr@${temp_dir}/${prefix}.csr \
        -d certificate_domains=$domain)

    local cert_id=$(echo $cert_request_response | jq -r '.id')

    if [ "$cert_id" == "null" ]; then
        echo "ERROR: ZeroSSL API returned error: $(echo $cert_request_response | jq -r '.error.type')"
        return 1
    fi

    # Handle Validation
    if [ "$challenge" = "cname" ]; then
        local validation_obj=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\"")
        local cname_host=$(echo $validation_obj | jq -r ".cname_validation_p1")
        local cname_target=$(echo $validation_obj | jq -r ".cname_validation_p2")
        local dns_auto_configured=false

        echo "ZeroSSL: Attempting to auto-configure CNAME..."

        # Try to set record via PowerDNS
        if manage_powerdns_record "$domain" "$cname_host" "CNAME" "$cname_target." "REPLACE"; then
            echo "ZeroSSL: Successfully set CNAME via PowerDNS."
            dns_auto_configured=true
            # Cleanup trap only if we created it
            trap "manage_powerdns_record '$domain' '$cname_host' 'CNAME' '$cname_target.' 'DELETE'" EXIT
        else
            echo "CNAME Challenge: $cname_host | $cname_target"
        fi

        # Poll for 10 minutes (60 retries * 10 seconds)
        for i in $(seq 1 60); do
            echo "ZeroSSL: Verifying CNAME... (Attempt $i/60)"

            # Trigger check
            curl -s -X POST "https://api.zerossl.com/certificates/$cert_id/challenges?access_key=$ZEROSSL_API_KEY" \
                -d validation_method=CNAME_CSR_HASH >/dev/null

            # Check status
            local check=$(curl -s "https://api.zerossl.com/certificates/$cert_id/download/return?access_key=$ZEROSSL_API_KEY")
            if echo "$check" | jq -e '."certificate.crt"' >/dev/null; then
                certificates_response="$check"
                break
            fi
            sleep 10
        done

        # Remove DNS record only if we auto-configured it
        if [ "$dns_auto_configured" = true ]; then
            manage_powerdns_record "$domain" "$cname_host" "CNAME" "$cname_target." "DELETE"
            trap - EXIT
        fi

    else # HTTP Challenge
        local file_content=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_content[]")
        local url=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_url_http")
        local file_name=${url##*/}
        local tmp_webroot="${temp_dir}/webroot"

        mkdir -p "$tmp_webroot/.well-known/pki-validation"
        echo -n "$file_content" >"$tmp_webroot/.well-known/pki-validation/$file_name"

        echo "ZeroSSL: Starting temp httpd..."
        httpd -f -p 80 -h "$tmp_webroot" &
        local httpd_pid=$!
        sleep 2

        for i in $(seq 1 60); do
            echo "ZeroSSL: Verifying HTTP... #$i"
            curl -s -X POST "https://api.zerossl.com/certificates/$cert_id/challenges?access_key=$ZEROSSL_API_KEY" \
                -d validation_method=HTTP_CSR_HASH >/dev/null

            local check=$(curl -s "https://api.zerossl.com/certificates/$cert_id/download/return?access_key=$ZEROSSL_API_KEY")
            if echo "$check" | jq -e '."certificate.crt"' >/dev/null; then
                certificates_response="$check"
                break
            fi
            sleep 10
        done

        kill "$httpd_pid" 2>/dev/null
    fi

    # Final Check
    if [ -z "$certificates_response" ] || ! echo "$certificates_response" | jq -e '."certificate.crt"' >/dev/null; then
        echo "ERROR: ZeroSSL validation timed out or failed."
        return 1
    fi

    echo "$certificates_response" | jq -r '."certificate.crt"' >"${temp_dir}/${prefix}_cert.pem"
    echo "$certificates_response" | jq -r '."ca_bundle.crt"' >"${temp_dir}/${prefix}_chain.pem"

    return 0
}

generate_cert_letsencrypt() {
    local prefix="$1"
    local challenge="$2"
    local dest_dir="$3"
    local domain="$4"
    local temp_dir="$5"

    local certbot='docker run --rm
                       -v /tmp:/tmp
                       -p 80:80
                       certbot/certbot'

    echo "Falling back to Let's Encrypt (Certbot)..."

    local le_out_dir="${temp_dir}/le_output"
    mkdir -p "$le_out_dir"

    if [ "$challenge" = "cname" ]; then
        echo "LE: Preparing DNS hook..."

        cat <<EOF >"${temp_dir}/authenticator.sh"
#!/bin/bash
DOMAIN="\$CERTBOT_DOMAIN"
TOKEN="\\"\$CERTBOT_VALIDATION\\""
SLD=\$(echo "\$DOMAIN" | rev | cut -d '.' -f 1,2 | rev)

http_code=\$(curl -s -o /dev/null -w "%{http_code}" -X PATCH "https://powerdns.vm.\$SLD/api/v1/servers/localhost/zones/vm.\$SLD" \
    --header "X-API-Key: $POWERDNS_API_KEY" \
    --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
    --header "Content-Type: application/json" \
    --data-raw "{
        \"rrsets\": [ {
            \"name\": \"_acme-challenge.\$DOMAIN.\",
            \"type\": \"TXT\",
            \"ttl\": 60,
            \"changetype\": \"REPLACE\",
            \"records\": [ { \"content\": \$TOKEN, \"disabled\": false } ]
        } ]
    }")

if [[ ! "\$http_code" =~ ^2 ]]; then
   echo "ERROR: PowerDNS update failed for \$DOMAIN. Custom domain DNS not supported in automated LE fallback."
   exit 1
fi
sleep 20 
EOF

        cat <<EOF >"${temp_dir}/cleanup.sh"
#!/bin/bash
DOMAIN="\$CERTBOT_DOMAIN"
SLD=\$(echo "\$DOMAIN" | rev | cut -d '.' -f 1,2 | rev)
curl -s -X PATCH "https://powerdns.vm.\$SLD/api/v1/servers/localhost/zones/vm.\$SLD" \
    --header "X-API-Key: $POWERDNS_API_KEY" \
    --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
    --header "Content-Type: application/json" \
    --data-raw "{
        \"rrsets\": [ {
            \"name\": \"_acme-challenge.\$DOMAIN.\",
            \"type\": \"TXT\",
            \"changetype\": \"DELETE\"
        } ]
    }"
EOF
        chmod +x "${temp_dir}/authenticator.sh" "${temp_dir}/cleanup.sh"

        $certbot certonly --staging --manual \
            --manual-auth-hook "${temp_dir}/authenticator.sh" \
            --manual-cleanup-hook "${temp_dir}/cleanup.sh" \
            --preferred-challenges dns \
            --config-dir "$le_out_dir/config" \
            --work-dir "$le_out_dir/work" \
            --logs-dir "$le_out_dir/logs" \
            --non-interactive --agree-tos --register-unsafely-without-email \
            -d "$domain"

    else
        # HTTP Challenge
        $certbot certonly --staging --standalone \
            --config-dir "$le_out_dir/config" \
            --work-dir "$le_out_dir/work" \
            --logs-dir "$le_out_dir/logs" \
            --non-interactive --agree-tos --register-unsafely-without-email \
            -d "$domain"
    fi

    if [ $? -ne 0 ]; then
        echo "ERROR: Certbot failed."
        return 1
    fi

    local cert_path="$le_out_dir/config/live/$domain"
    cp "$cert_path/cert.pem" "${temp_dir}/${prefix}_cert.pem"
    cp "$cert_path/chain.pem" "${temp_dir}/${prefix}_chain.pem"
    cp "$cert_path/privkey.pem" "${temp_dir}/${prefix}_private.pem"

    return 0
}

# --- Main Logic ---

generate_cert() {
    local prefix="$1"
    local challenge="${2:-http}"
    local dest_dir="${3:-.}"
    local domain="${4:-secretvm.scrtlabs.com}"

    mkdir -p "${dest_dir}"
    local temp_dir=$(mktemp -d)

    if generate_cert_zerossl "$prefix" "$challenge" "$dest_dir" "$domain" "$temp_dir"; then
        echo "SUCCESS: ZeroSSL certificate generated."
    else
        echo "WARNING: ZeroSSL failed. Falling back to Let's Encrypt..."

        if generate_cert_letsencrypt "$prefix" "$challenge" "$dest_dir" "$domain" "$temp_dir"; then
            echo "SUCCESS: Let's Encrypt certificate generated."
        else
            echo "ERROR: Both ZeroSSL and Let's Encrypt failed."
            cleanup_temp "$temp_dir"
            return 1
        fi
    fi

    cat "${temp_dir}/${prefix}_cert.pem" "${temp_dir}/${prefix}_chain.pem" >"${temp_dir}/${prefix}_fullchain.pem"

    cp "${temp_dir}/${prefix}_private.pem" "${dest_dir}/"
    cp "${temp_dir}/${prefix}_cert.pem" "${dest_dir}/"
    cp "${temp_dir}/${prefix}_chain.pem" "${dest_dir}/"
    cp "${temp_dir}/${prefix}_fullchain.pem" "${dest_dir}/"

    openssl x509 -pubkey -noout -in "${temp_dir}/${prefix}_cert.pem" >"${dest_dir}/${prefix}_public.pem"

    chmod 644 "${dest_dir}/${prefix}_cert.pem" "${dest_dir}/${prefix}_public.pem" \
        "${dest_dir}/${prefix}_chain.pem" "${dest_dir}/${prefix}_fullchain.pem"
    chmod 600 "${dest_dir}/${prefix}_private.pem"

    openssl x509 -noout -text -in "${dest_dir}/${prefix}_cert.pem" | grep -E "Issuer:|Subject:|Not Before:|Not After:"

    cleanup_temp "$temp_dir"
}
