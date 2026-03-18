#!/bin/bash

# helper function, tests if a variable is a valid hex-encoded data
test_valid_hex_data()
{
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

generate_amd_report_data()
{
    local report_data="$1"
    hex_string_to_bin_file $report_data /tmp/request-data.bin
    truncate -s 64 /tmp/request-data.bin
    cat /tmp/request-data.bin
    rm /tmp/request-data.bin
}

bin_file_to_hex_string() {
    local filename="$1" 
    echo $(od -t x1 -An -v $filename | tr -d '\n ')
}

bin_file_to_b64_string() {
    local filename="$1" 
    base64 "$filename" | tr -d '\n'
}

b64_string_to_bin_file() {
    local b64_string="$1" 
    local dest_filename="$2"
    echo $b64_string | base64 -d > $dest_filename
}

hex_string_to_bin_file() {
    local hex_string="$1" 
    local dest_filename="$2"
    printf "$(echo $hex_string | sed 's/../\\x&/g')" > $dest_filename
}
