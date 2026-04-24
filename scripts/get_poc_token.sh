#!/usr/bin/env bash
set -euo pipefail

# ---- Config ----
M=3
PEERS_LIST_URL="https://raw.githubusercontent.com/proofofcloud/trust-server/main/public_info/peers_list.txt"

need_cmd() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1" >&2; exit 2; }; }
need_cmd curl
need_cmd jq

# Fetch cosigners from remote peers list
fetch_cosigners() {
  local peers
  if ! peers="$(curl -sS --fail "$PEERS_LIST_URL" 2>/dev/null)"; then
    echo "Error: failed to fetch peers list from $PEERS_LIST_URL" >&2
    exit 2
  fi

  local urls=()
  while IFS= read -r line; do
    # Skip empty lines and comments
    [[ -z "$line" || "$line" =~ ^# ]] && continue
    # Remove trailing slash if present, then append /get_jwt
    line="${line%/}"
    urls+=("${line}/get_jwt")
  done <<< "$peers"

  if (( ${#urls[@]} == 0 )); then
    echo "Error: no peers found in peers list" >&2
    exit 2
  fi

  printf '%s\n' "${urls[@]}"
}

COSIGNERS=()
while IFS= read -r _line; do
  COSIGNERS+=("$_line")
done < <(fetch_cosigners)

echo "Fetched ${#COSIGNERS[@]} cosigner(s) from peers list" >&2

# ---- Args ----
if [[ $# -ne 1 ]]; then
  echo "Usage: $0 /path/to/my_quote.txt" >&2
  exit 2
fi

QUOTE_PATH="$1"
if [[ ! -f "$QUOTE_PATH" ]]; then
  echo "Error: quote file not found: $QUOTE_PATH" >&2
  exit 2
fi

QUOTE="$(cat "$QUOTE_PATH")"
TIMESTAMP=$(date +%s)

need_cmd() { command -v "$1" >/dev/null 2>&1 || { echo "Missing required command: $1" >&2; exit 2; }; }
need_cmd curl
need_cmd jq

# ---- Helpers ----
post_json() {
  local url="$1"
  local payload="$2"
  curl -sS --fail \
    -X POST "$url" \
    -H "Content-Type: application/json" \
    -d "$payload"
}

# Builds {"quote":"...","nonces":{...},"partial_sigs":{...}} with jq
payload() {
  local nonces_json="${1:-null}"
  local partial_sigs_json="${2:-null}"

  jq -cn \
    --arg quote "$QUOTE" \
    --argjson timestamp "$TIMESTAMP" \
    --argjson nonces "$nonces_json" \
    --argjson partial_sigs "$partial_sigs_json" \
    '
    {
      quote: $quote,
      timestamp: $timestamp
    }
    + (if $nonces != null then {nonces: $nonces} else {} end)
    + (if $partial_sigs != null then {partial_sigs: $partial_sigs} else {} end)
    '
}

# ---- Stage 1: collect moniker+nonce until quorum ----
declare -A URL_BY_MONIKER=()
declare -A NONCE_BY_MONIKER=()

echo "Stage 1: collecting nonces (need M=$M)..." >&2

for url in "${COSIGNERS[@]}"; do
  payload="$(payload)"
  echo "  -> $url" >&2
  if ! resp="$(post_json "$url" "$payload" 2>/dev/null)"; then
    echo "     (skip: request failed)" >&2
    continue
  fi

  moniker="$(jq -r '.moniker // empty' <<<"$resp")"
  nonce="$(jq -r '.nonce // empty' <<<"$resp")"

  if [[ -z "$moniker" || -z "$nonce" ]]; then
    echo "     (skip: missing moniker/nonce)" >&2
    continue
  fi

  # If duplicate moniker appears, keep first (or overwrite—your choice)
  if [[ -n "${NONCE_BY_MONIKER[$moniker]+x}" ]]; then
    echo "     (warn: duplicate moniker '$moniker', ignoring this one)" >&2
    continue
  fi

  URL_BY_MONIKER["$moniker"]="$url"
  NONCE_BY_MONIKER["$moniker"]="$nonce"
  echo "     accepted: moniker=$moniker" >&2

  if (( ${#NONCE_BY_MONIKER[@]} >= M )); then
    break
  fi
done

if (( ${#NONCE_BY_MONIKER[@]} < M )); then
  echo "Error: only got ${#NONCE_BY_MONIKER[@]} approvals, need $M" >&2
  exit 1
fi

# Choose exactly M monikers deterministically (sorted)
mapfile -t CHOSEN_MONIKERS < <(printf "%s\n" "${!NONCE_BY_MONIKER[@]}" | sort | head -n "$M")

echo "Chosen quorum:" >&2
printf "  - %s\n" "${CHOSEN_MONIKERS[@]}" >&2

# Build nonces JSON object: {"alice":"...","bob":"..."}
nonces_json="$(jq -cn 'reduce inputs as $i ({}; . * $i)' \
  < <(
    for m in "${CHOSEN_MONIKERS[@]}"; do
      jq -cn --arg k "$m" --arg v "${NONCE_BY_MONIKER[$m]}" '{($k):$v}'
    done
  )
)"

# ---- Stage 2: chain partial signatures ----
partial_sigs_json='{}'

echo "Stage 2: chaining signatures..." >&2
for i in "${!CHOSEN_MONIKERS[@]}"; do
  moniker="${CHOSEN_MONIKERS[$i]}"
  url="${URL_BY_MONIKER[$moniker]}"

  payload="$(payload "$nonces_json" "$partial_sigs_json")"

  echo "  -> $url (as $moniker)" >&2
  if ! resp="$(post_json "$url" "$payload" 2>/dev/null)"; then
    echo "Error: signing step failed at $url (moniker=$moniker)" >&2
    exit 1
  fi

  # If final JWT present, output and finish
  jwt="$(jq -r '.jwt // empty' <<<"$resp")"
  if [[ -n "$jwt" ]]; then
    echo "$resp" | jq -c .
    exit 0
  fi

  # Otherwise expect a map like {"alice":"sig..."} or {"alice":"...","bob":"..."}
  if ! jq -e 'type=="object" and (has("jwt")|not)' >/dev/null <<<"$resp"; then
    echo "Error: unexpected response from $url: $resp" >&2
    exit 1
  fi

  # Merge returned partial sigs into accumulated map
  partial_sigs_json="$(jq -cn --argjson a "$partial_sigs_json" --argjson b "$resp" '$a * $b')"

  echo "     partial_sigs now has $(jq 'length' <<<"$partial_sigs_json") entries" >&2
done

echo "Error: chain finished but no final jwt was returned." >&2
echo "Last partial_sigs: $partial_sigs_json" >&2
exit 1
