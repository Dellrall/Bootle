#!/usr/bin/env bash
# ==============================================================================
# Bootle Detection Rules Generator
# Generates the JSON rules files. Nothing is fetched from the network.
# With BOOTLE_RULES_SIGNING_KEY=<Ed25519 PEM file> it writes each "<file>.sig" (raw 64-byte
# signature that bootle checks against its built-in public key); without it the existing .sig
# files are kept, and bootle refuses any file whose bytes changed.
# - UEFI DBX revocations: from the vendored Microsoft dbx list (rules/sources/) via
#   scripts/gen_dbx_rules.py, which also writes src/dbx_builtin.inc when run from the repo.
# - LKM rootkit, MBR/VBR bootkit and rootkit file IOC rules: edited by hand in rules/*.json; this script
#   validates them and regenerates src/{lkm,mbr,ioc}_builtin.inc via scripts/gen_builtin_rules.py.
# From the repo root, `scripts/update_rules.sh rules` reproduces the committed rules/ byte-for-byte.
# ==============================================================================
set -euo pipefail

# Monotonic rules version, written into the dbx file and required in the hand-edited rules/*.json. Bump it with RULES_MIN_VERSION in include/rules_loader.h and the
# first line of rules/bootkits.yar whenever a rule is removed or narrowed, so older signed packs are refused.
RULES_VERSION=2

# Fall back to ./rules only without an explicit target: a named directory is created, never swapped for ./rules.
RULES_DIR="${1:-/persistence/rules}"
if [ -z "${1:-}" ] && [ ! -d "${RULES_DIR}" ]; then
    RULES_DIR="rules"
fi
mkdir -p "${RULES_DIR}"

echo "=== Bootle Forensic Threat Rule Generator ==="
echo "Target Rules Directory: ${RULES_DIR}"

# 1. UEFI DBX revocations (sha256 = Authenticode PE image hash), generated from the vendored
# copy of Microsoft's dbx list. Refresh rules/sources/dbx_info_msft_latest.json from
# https://github.com/microsoft/secureboot_objects (PreSignedObjects/DBX/) to update it.
echo "[+] Writing UEFI DBX revocation database from Microsoft's dbx list..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DBX_INC=()
[ -d "${REPO_ROOT}/src" ] && DBX_INC=("${REPO_ROOT}/src/dbx_builtin.inc")
DBX_COUNT="$(BOOTLE_RULES_VERSION="${RULES_VERSION}" python3 "${SCRIPT_DIR}/gen_dbx_rules.py" "${REPO_ROOT}/rules/sources/dbx_info_msft_latest.json" \
    "${RULES_DIR}/uefi_dbx_revocations.json" "${DBX_INC[@]}")"

# 2. LKM rootkit, MBR/VBR bootkit and rootkit file IOC rules: rules/*.json in the repo is the single source.
# Validate it, copy it to another target directory, and regenerate the built-in C tables from it.
HAND_RULES=(lkm_rootkit_signatures mbr_bootkit_signatures rootkit_file_iocs)
for f in "${HAND_RULES[@]}"; do
    python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1], encoding="utf-8")).get("version") != int(sys.argv[2]))' \
        "${REPO_ROOT}/rules/${f}.json" "${RULES_VERSION}" \
        || { echo "[-] rules/${f}.json must be valid JSON with \"version\": ${RULES_VERSION}" >&2; exit 1; }
    if [ ! "${REPO_ROOT}/rules/${f}.json" -ef "${RULES_DIR}/${f}.json" ]; then
        cp "${REPO_ROOT}/rules/${f}.json" "${RULES_DIR}/${f}.json"
    fi
done
if [ -d "${REPO_ROOT}/src" ]; then
    echo "[+] Regenerating built-in LKM/MBR/IOC tables from rules/*.json..."
    python3 "${SCRIPT_DIR}/gen_builtin_rules.py" "${REPO_ROOT}/rules" "${REPO_ROOT}/src"
fi

SIGN_KEY="${BOOTLE_RULES_SIGNING_KEY:-${BOOTO_RULES_SIGNING_KEY:-}}"
if [ -n "${SIGN_KEY}" ]; then
    echo "[+] Signing rules files (Ed25519)..."
    for f in uefi_dbx_revocations lkm_rootkit_signatures mbr_bootkit_signatures rootkit_file_iocs; do
        openssl pkeyutl -sign -rawin -inkey "${SIGN_KEY}" \
            -in "${RULES_DIR}/${f}.json" -out "${RULES_DIR}/${f}.json.sig"
    done
    # bootkits.yar is written by hand, not generated; re-sign it with the pack once its version line matches.
    if [ -f "${RULES_DIR}/bootkits.yar" ]; then
        yar_head="$(head -n 1 "${RULES_DIR}/bootkits.yar")"
        if [ "${yar_head}" != "// bootle_rules_version: ${RULES_VERSION}" ] && \
           [ "${yar_head}" != "// booto_rules_version: ${RULES_VERSION}" ]; then
            echo "[-] ${RULES_DIR}/bootkits.yar must start with '// bootle_rules_version: ${RULES_VERSION}' (or '// booto_rules_version: ${RULES_VERSION}')" >&2
            exit 1
        fi
        openssl pkeyutl -sign -rawin -inkey "${SIGN_KEY}" \
            -in "${RULES_DIR}/bootkits.yar" -out "${RULES_DIR}/bootkits.yar.sig"
    fi
    echo "[+] Verifying signatures..."
    PUB_KEY="$(mktemp)"
    trap 'rm -f "${PUB_KEY}"' EXIT
    openssl pkey -in "${SIGN_KEY}" -pubout -out "${PUB_KEY}"
    for f in "${RULES_DIR}"/*.json "${RULES_DIR}/bootkits.yar"; do
        [ -f "${f}" ] || continue
        openssl pkeyutl -verify -pubin -inkey "${PUB_KEY}" -rawin -in "${f}" -sigfile "${f}.sig" >/dev/null \
            || { echo "[-] Signature check failed: ${f}" >&2; exit 1; }
    done
else
    echo "[!] BOOTLE_RULES_SIGNING_KEY not set: existing .sig files kept; changed rules will be refused."
fi

echo "=== Rules Generated Successfully ==="
echo "Total DBX Rules: ${DBX_COUNT}"
