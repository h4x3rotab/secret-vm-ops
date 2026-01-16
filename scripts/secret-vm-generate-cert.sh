#!/bin/bash

manage_cloudflare_record() {
    local domain="$1"
    local name="$2"
    local type="$3"
    local content="$4"
    local action="$5" # DELETE or REPLACE

    # Find the Zone ID
    # We strip subdomains until we find a matching zone in Cloudflare
    local zone_name="$domain"
    local zone_id=""

    while [ "$zone_name" != "" ]; do
        local response=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=$zone_name" \
            -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
            -H "Content-Type: application/json")

        zone_id=$(echo "$response" | jq -r '.result[0].id')

        if [ "$zone_id" != "null" ] && [ -n "$zone_id" ]; then
            break
        fi
        # Strip one subdomain level (e.g., a.b.com -> b.com)
        zone_name=$(echo "$zone_name" | cut -d. -f2-)
    done

    if [ -z "$zone_id" ] || [ "$zone_id" == "null" ]; then
        echo "ERROR: Could not find Cloudflare Zone for $domain"
        return 1
    fi

    local existing_record=$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records?type=$type&name=$name" \
        -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
        -H "Content-Type: application/json")

    local record_id=$(echo "$existing_record" | jq -r '.result[0].id')

    if [ "$action" == "REPLACE" ]; then
        local response=""

        if [ "$record_id" != "null" ] && [ -n "$record_id" ]; then
            # Record exists -> UPDATE (PUT)
            response=$(curl -s -X PUT "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records/$record_id" \
                -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
                -H "Content-Type: application/json" \
                --data "{
                    \"type\": \"$type\",
                    \"name\": \"$name\",
                    \"content\": \"$content\",
                    \"ttl\": 120,
                    \"proxied\": false
                }")
        else
            # Record does not exist -> CREATE (POST)
            response=$(curl -s -X POST "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records" \
                -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
                -H "Content-Type: application/json" \
                --data "{
                    \"type\": \"$type\",
                    \"name\": \"$name\",
                    \"content\": \"$content\",
                    \"ttl\": 120,
                    \"proxied\": false
                }")
        fi

        if echo "$response" | jq -e '.success' >/dev/null; then
            return 0
        else
            echo "ERROR: Cloudflare DNS Update Failed: $(echo $response | jq -r '.errors[0].message')"
            return 1
        fi

    elif [ "$action" == "DELETE" ]; then
        if [ -n "$record_id" ] && [ "$record_id" != "null" ]; then
            curl -s -X DELETE "https://api.cloudflare.com/client/v4/zones/$zone_id/dns_records/$record_id" \
                -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
                -H "Content-Type: application/json" >/dev/null
        fi
        return 0
    fi
}

manage_powerdns_record() {
    local domain="$1"
    local name="$2"
    local type="$3"
    local content="$4"
    local action="$5"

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

manage_dns_record() {
    if [ -n "$CLOUDFLARE_API_KEY" ]; then
        manage_cloudflare_record "$@"
    else
        manage_powerdns_record "$@"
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
    [ -n "$CLOUDFLARE_API_KEY" ] && echo "Using Cloudflare for DNS challenges."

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

    if [ "$cert_id" == "null" ] || [ -z "$cert_id" ]; then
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

        if manage_dns_record "$domain" "$cname_host" "CNAME" "$cname_target" "REPLACE"; then
            echo "ZeroSSL: Successfully set CNAME record."
            dns_auto_configured=true
            trap "manage_dns_record '$domain' '$cname_host' 'CNAME' '$cname_target' 'DELETE'" EXIT
        else
            echo "----------------------------------------------------------------"
            echo "WARNING: Auto-configuration failed."
            if [ -n "$CLOUDFLARE_API_KEY" ]; then
                echo "Reason: Cloudflare API request failed (check Key or Permissions)."
            else
                echo "Reason: PowerDNS denied access (Custom Domain?)"
            fi
            echo "CNAME Challenge: $cname_host | $cname_target"
        fi

        for i in $(seq 1 60); do
            echo "ZeroSSL: Verifying CNAME... (Attempt $i/60)"

            curl -s -X POST "https://api.zerossl.com/certificates/$cert_id/challenges?access_key=$ZEROSSL_API_KEY" \
                -d validation_method=CNAME_CSR_HASH >/dev/null

            local check=$(curl -s "https://api.zerossl.com/certificates/$cert_id/download/return?access_key=$ZEROSSL_API_KEY")
            if echo "$check" | jq -e '."certificate.crt"' >/dev/null; then
                certificates_response="$check"
                break
            fi
            sleep 10
        done

        if [ "$dns_auto_configured" = true ]; then
            manage_dns_record "$domain" "$cname_host" "CNAME" "$cname_target" "DELETE"
            trap - EXIT
        fi

    else # HTTP Challenge
        local file_content=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_content[]")
        local url=$(echo $cert_request_response | jq -r ".validation.other_methods.\"$domain\".file_validation_url_http")
        local file_name=${url##*/}
        local tmp_webroot="${temp_dir}/webroot"

        mkdir -p "$tmp_webroot/.well-known/pki-validation"
        echo -n "$file_content" >"$tmp_webroot/.well-known/pki-validation/$file_name"

        httpd -f -p 80 -h "$tmp_webroot" &
        local httpd_pid=$!
        sleep 2

        for i in $(seq 1 60); do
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

    if [ -z "$certificates_response" ] || ! echo "$certificates_response" | jq -e '."certificate.crt"' >/dev/null; then
        echo "ERROR: ZeroSSL validation failed."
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
        echo "LE: Preparing DNS hook (Checking for Cloudflare Key)..."

        cat <<EOF >"${temp_dir}/authenticator.sh"
#!/bin/bash
DOMAIN="\$CERTBOT_DOMAIN"
TOKEN="\$CERTBOT_VALIDATION"
# Note: Certbot might provide quoted string, ensure it is clean
TOKEN=\$(echo "\$TOKEN" | tr -d '"')

if [ -n "$CLOUDFLARE_API_KEY" ]; then
    echo "Hook: Using Cloudflare..."
    
    # 1. Find Zone
    ZONE_NAME="\$DOMAIN"
    ZONE_ID=""
    while [ "\$ZONE_NAME" != "" ]; do
        RESP=\$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=\$ZONE_NAME" \
            -H "Authorization: Bearer $CLOUDFLARE_API_KEY" -H "Content-Type: application/json")
        ZONE_ID=\$(echo "\$RESP" | jq -r '.result[0].id')
        [ "\$ZONE_ID" != "null" ] && [ -n "\$ZONE_ID" ] && break
        ZONE_NAME=\$(echo "\$ZONE_NAME" | cut -d. -f2-)
    done

    if [ -z "\$ZONE_ID" ]; then
        echo "Hook Error: Cloudflare Zone not found"
        exit 1
    fi

    # 2. Create Record
    curl -s -X POST "https://api.cloudflare.com/client/v4/zones/\$ZONE_ID/dns_records" \
        -H "Authorization: Bearer $CLOUDFLARE_API_KEY" \
        -H "Content-Type: application/json" \
        --data "{
            \"type\": \"TXT\",
            \"name\": \"_acme-challenge.\$DOMAIN\",
            \"content\": \"\$TOKEN\",
            \"ttl\": 120
        }"
else
    echo "Hook: Using PowerDNS..."
    SLD=\$(echo "\$DOMAIN" | rev | cut -d '.' -f 1,2 | rev)
    
    HTTP_CODE=\$(curl -s -o /dev/null -w "%{http_code}" -X PATCH "https://powerdns.vm.\$SLD/api/v1/servers/localhost/zones/vm.\$SLD" \
        --header "X-API-Key: $POWERDNS_API_KEY" \
        --header "Authorization: Basic $POWERDNS_CREDENTIALS" \
        --header "Content-Type: application/json" \
        --data-raw "{
            \"rrsets\": [ {
                \"name\": \"_acme-challenge.\$DOMAIN.\",
                \"type\": \"TXT\",
                \"ttl\": 60,
                \"changetype\": \"REPLACE\",
                \"records\": [ { \"content\": \"\\"\$TOKEN\\"\", \"disabled\": false } ]
            } ]
        }")
    
    if [[ ! "\$HTTP_CODE" =~ ^2 ]]; then
        echo "Hook Error: PowerDNS denied access. Automated LE fallback not supported without Cloudflare Key."
        exit 1
    fi
fi
sleep 20
EOF

        cat <<EOF >"${temp_dir}/cleanup.sh"
#!/bin/bash
DOMAIN="\$CERTBOT_DOMAIN"
TOKEN="\$CERTBOT_VALIDATION"
TOKEN=\$(echo "\$TOKEN" | tr -d '"')

if [ -n "$CLOUDFLARE_API_KEY" ]; then
    # 1. Find Zone
    ZONE_NAME="\$DOMAIN"
    ZONE_ID=""
    while [ "\$ZONE_NAME" != "" ]; do
        RESP=\$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones?name=\$ZONE_NAME" \
            -H "Authorization: Bearer $CLOUDFLARE_API_KEY" -H "Content-Type: application/json")
        ZONE_ID=\$(echo "\$RESP" | jq -r '.result[0].id')
        [ "\$ZONE_ID" != "null" ] && [ -n "\$ZONE_ID" ] && break
        ZONE_NAME=\$(echo "\$ZONE_NAME" | cut -d. -f2-)
    done

    # 2. Find Record ID
    REC_ID=\$(curl -s -X GET "https://api.cloudflare.com/client/v4/zones/\$ZONE_ID/dns_records?type=TXT&name=_acme-challenge.\$DOMAIN&content=\$TOKEN" \
         -H "Authorization: Bearer $CLOUDFLARE_API_KEY" -H "Content-Type: application/json" | jq -r '.result[0].id')
    
    # 3. Delete
    if [ -n "\$REC_ID" ] && [ "\$REC_ID" != "null" ]; then
        curl -s -X DELETE "https://api.cloudflare.com/client/v4/zones/\$ZONE_ID/dns_records/\$REC_ID" \
            -H "Authorization: Bearer $CLOUDFLARE_API_KEY" -H "Content-Type: application/json"
    fi
else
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
fi
EOF
        chmod +x "${temp_dir}/authenticator.sh" "${temp_dir}/cleanup.sh"

        $certbot certonly --manual \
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
        $certbot certonly --standalone \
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

    local ip_addr=${IP_ADDR%%/*}
    if [ -n "$CLOUDFLARE_API_KEY" ] && [ -n "$ip_addr" ]; then
        echo "Configuring A record for $domain -> $ip_addr"
        if ! manage_cloudflare_record "$domain" "$domain" "A" "$ip_addr" "REPLACE"; then
            echo "ERROR: Failed to set A record in Cloudflare. Aborting."
            return 1
        fi
        echo "A record set successfully. Waiting 10s for propagation..."
        sleep 10
    fi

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
