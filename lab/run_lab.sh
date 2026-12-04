#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/docker-compose.yml"
REQUESTED_CVE="${1:-}"

CVE_IDS=(
    CVE-2014-0160
    CVE-2017-12615
    CVE-2018-15473
    CVE-2021-41773
    CVE-2021-44228
    CVE-2026-24061
)

if (( $# > 1 )); then
    printf 'Usage: bash lab/run_lab.sh [CVE-ID]\n' >&2
    exit 2
fi

if [[ -z "$REQUESTED_CVE" ]]; then
    printf 'Choose a CVE lab:\n'
    for i in "${!CVE_IDS[@]}"; do
        printf '  %s) %s\n' "$((i + 1))" "${CVE_IDS[$i]}"
    done
    read -rp 'CVE number: ' choice
    if [[ ! "$choice" =~ ^[0-9]+$ ]] || (( choice < 1 || choice > ${#CVE_IDS[@]} )); then
        printf 'Invalid selection.\n' >&2
        exit 2
    fi
    REQUESTED_CVE="${CVE_IDS[$((choice - 1))]}"
fi

if [[ ! " ${CVE_IDS[*]} " =~ " ${REQUESTED_CVE} " ]]; then
        printf 'Unknown CVE: %s\n' "$REQUESTED_CVE" >&2
        exit 2
fi

export LAB_CVE_ID="$REQUESTED_CVE"
export LAB_CIDR="${LAB_CIDR:-172.29.50.0/24}"

printf 'Starting agent with target for %s on %s\n' "$LAB_CVE_ID" "$LAB_CIDR"
podman compose -f "$COMPOSE_FILE" down
podman compose -f "$COMPOSE_FILE" up --build --abort-on-container-exit --exit-code-from agent
