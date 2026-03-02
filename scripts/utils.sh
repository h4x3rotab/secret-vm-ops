#!/bin/bash

# helper function, tests if a variable is a valid hex-encoded data
test_valid_hex_data() {
    local var_name="$1"
    local var_value="${!var_name}"

    if [[ -n "$var_value" && "$var_value" =~ ^[[:xdigit:]]+$ ]]; then
        return 0
        # Valid hex
    else
        # echo "invalid value for " $var_name ": " $var_value
        g_Error=$(echo "invalid value for " $var_name ": " $var_value)
        return 1
    fi
}

generate_quote() {
    local hex_report_data="$1"
    # Use the process ID ($$) to ensure the report directory is unique
    local report_dir="/sys/kernel/config/tsm/report/req_$$"

    if ! mkdir -p "$report_dir"; then
        echo "Error: Failed to create TSM report directory at $report_dir" >&2
        return 1
    fi

    if [ -n "$hex_report_data" ]; then
        if [ ${#hex_report_data} -ne 128 ]; then
            echo "Error: Report data must be exactly 128 hex characters (64 bytes)." >&2
            rmdir "$report_dir"
            return 1
        fi

        # Convert hex string to raw binary and write directly to inblob
        echo -n -e "$(echo "$hex_report_data" | sed 's/../\\x&/g')" >"$report_dir/inblob"
    fi

    local quote_hex
    if ! quote_hex=$(hexdump -v -e '/1 "%02x"' "$report_dir/outblob"); then
        echo "Error: Failed to read outblob." >&2
        rmdir "$report_dir"
        return 1
    fi

    rmdir "$report_dir"
    echo "$quote_hex"
}
