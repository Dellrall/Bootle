#!/usr/bin/env bash
# ==============================================================================
# Bootle Detection Rules Generator
# Generates the JSON rules files. Nothing is fetched from the network.
# With BOOTLE_RULES_SIGNING_KEY=<Ed25519 PEM file> it writes each "<file>.sig" (raw 64-byte
# signature that bootle checks against its built-in public key); without it the existing .sig
# files are kept, and bootle refuses any file whose bytes changed.
# - UEFI DBX revocations: from the vendored Microsoft dbx list (rules/sources/) via
#   scripts/gen_dbx_rules.py, which also writes src/dbx_builtin.inc when run from the repo.
# - LKM rootkit, MBR/VBR bootkit and rootkit file IOC rules: kept in sync by hand with the built-in
#   tables in src/rules_loader.c.
# From the repo root, `scripts/update_rules.sh rules` reproduces the committed rules/ byte-for-byte.
# ==============================================================================
set -euo pipefail

# Monotonic rules version, written into every file. Bump it with RULES_MIN_VERSION in include/rules_loader.h and the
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

# 2. Linux LKM / Ring-0 rootkit symbol signatures
echo "[+] Writing LKM Ring-0 rootkit signatures..."
{ printf '{\n  "version": %s,\n' "${RULES_VERSION}"; cat << 'EOF_LKM'; } > "${RULES_DIR}/lkm_rootkit_signatures.json"
  "signatures": [
    {
      "name": "Syscall Table Hooking",
      "rule_id": "LKM_HOOK_SYS_CALL_TABLE",
      "severity": "CRITICAL",
      "description": "Direct reference or modification to the kernel sys_call_table",
      "symbols": ["sys_call_table"]
    },
    {
      "name": "Dynamic Kernel Symbol Resolution",
      "rule_id": "LKM_KALLSYMS_LOOKUP",
      "severity": "MEDIUM",
      "description": "Resolves unexported kernel symbols at runtime (used for syscall hooking)",
      "symbols": ["kallsyms_lookup_name"]
    },
    {
      "name": "Diamorphine Rootkit",
      "rule_id": "LKM_DIAMORPHINE_CORE",
      "severity": "CRITICAL",
      "description": "Matches Diamorphine rootkit core symbol signatures",
      "symbols": ["diamorphine"]
    },
    {
      "name": "Kill Syscall Interceptor",
      "rule_id": "LKM_HOOK_KILL",
      "severity": "CRITICAL",
      "description": "Hooks sys_kill to execute root backdoor signals (e.g. signal 64 root escalation)",
      "symbols": ["hacked_kill"]
    },
    {
      "name": "Directory Entry Hider",
      "rule_id": "LKM_HOOK_GETDENTS",
      "severity": "CRITICAL",
      "description": "Hooks sys_getdents to hide rootkit files and directories from userland",
      "symbols": ["hacked_getdents"]
    },
    {
      "name": "Directory Entry Hider (64-bit)",
      "rule_id": "LKM_HOOK_GETDENTS64",
      "severity": "CRITICAL",
      "description": "Hooks sys_getdents64 to hide rootkit files and directories from userland",
      "symbols": ["hacked_getdents64"]
    },
    {
      "name": "LKM Kernel Object Hiding (DKOM)",
      "rule_id": "LKM_DKOM_HIDE_MODULE",
      "severity": "CRITICAL",
      "description": "Unlinks module from the sysfs/lsmod list using Direct Kernel Object Manipulation",
      "symbols": ["is_invisible"]
    },
    {
      "name": "Process Hiding Mechanism",
      "rule_id": "LKM_DKOM_HIDE_PROC",
      "severity": "CRITICAL",
      "description": "Hides malicious PID structures from /proc directory walks",
      "symbols": ["hide_proc"]
    },
    {
      "name": "Ftrace Syscall Hijack",
      "rule_id": "LKM_FTRACE_HOOK_INSTALL",
      "severity": "CRITICAL",
      "description": "Uses Linux ftrace subsystem to redirect kernel execution flow",
      "symbols": ["fh_install_hook"]
    },
    {
      "name": "Ftrace Hook Uninstaller",
      "rule_id": "LKM_FTRACE_HOOK_REMOVE",
      "severity": "HIGH",
      "description": "Ftrace hook removal routine",
      "symbols": ["fh_remove_hook"]
    },
    {
      "name": "Khook In-Kernel Hooking Engine",
      "rule_id": "LKM_KHOOK_ENGINE",
      "severity": "CRITICAL",
      "description": "Generic kernel-mode inline function hooking framework",
      "symbols": ["khook_init"]
    },
    {
      "name": "Reptile Rootkit Hook",
      "rule_id": "LKM_REPTILE_HOOK",
      "severity": "CRITICAL",
      "description": "Matches Reptile Linux rootkit network and file hook signatures",
      "symbols": ["rep_hook"]
    },
    {
      "name": "Suterusu Rootkit",
      "rule_id": "LKM_SUTERUSU_SIGNATURE",
      "severity": "CRITICAL",
      "description": "Matches Suterusu LKM rootkit framework signatures",
      "symbols": ["suterusu"]
    },
    {
      "name": "TCP Network Port Hider",
      "rule_id": "LKM_NET_PORT_HIDER",
      "severity": "CRITICAL",
      "description": "Hooks tcp4_seq_show to hide listening reverse shell ports from netstat/ss",
      "symbols": ["tcp4_seq_show"]
    },
    {
      "name": "UDP Network Port Hider",
      "rule_id": "LKM_NET_PORT_HIDER",
      "severity": "CRITICAL",
      "description": "Hooks udp4_seq_show to hide UDP listening ports",
      "symbols": ["udp4_seq_show"]
    }
  ]
}
EOF_LKM

# 3. MBR / VBR bootkit byte-pattern signatures
#    target: "mbr_bootstrap" (sector 0, first 446 bytes) | "vbr_sector" (partition boot sector, 512 bytes)
#    unknown_bootloader_only: fire only when no known bootloader was identified in the MBR
echo "[+] Writing MBR/VBR bootkit signatures..."
{ printf '{\n  "version": %s,\n' "${RULES_VERSION}"; cat << 'EOF_MBR'; } > "${RULES_DIR}/mbr_bootkit_signatures.json"
  "signatures": [
    {
      "name": "Rovnix / Carberp MBR Bootkit",
      "rule_id": "MBR_BOOTKIT_ROVNIX",
      "target": "mbr_bootstrap",
      "severity": "CRITICAL",
      "unknown_bootloader_only": false,
      "description": "Matches Rovnix/Carberp MBR bootstrap hook redirecting execution to hidden sectors before partition table",
      "patterns_hex": ["fa31c08ed88ed0bc007cfbcd13"]
    },
    {
      "name": "Rovnix / Carberp MBR Bootkit (shared prologue)",
      "rule_id": "MBR_BOOTKIT_ROVNIX",
      "target": "mbr_bootstrap",
      "severity": "CRITICAL",
      "unknown_bootloader_only": true,
      "description": "Matches the Rovnix/Carberp MBR setup prologue, which legitimate boot loaders share, in unrecognized MBR code",
      "patterns_hex": ["fa33c08ed08ed88ec0bc007c"]
    },
    {
      "name": "TDL4 / Sinowal (Mebroot) Bootkit",
      "rule_id": "MBR_BOOTKIT_TDL4_MEBROOT",
      "target": "mbr_bootstrap",
      "severity": "CRITICAL",
      "unknown_bootloader_only": false,
      "description": "Intercepts and rewires INT 13h BIOS disk handler to execute rootkit payload from reserved sectors",
      "patterns_hex": ["31c08ed889164c00", "8cc88ed8a14c00"]
    },
    {
      "name": "Stoned / Legacy MBR Bootkit",
      "rule_id": "MBR_BOOTKIT_STONED",
      "target": "mbr_bootstrap",
      "severity": "CRITICAL",
      "unknown_bootloader_only": false,
      "description": "Classic MBR bootkit hooking INT 13h and relocating original boot sector to high memory (0x9FC0)",
      "patterns_hex": ["596f7572205043206973206e6f772053746f6e656421", "cd137205ea0000c09f"]
    },
    {
      "name": "HermeticWiper / Ransomware MBR Payload",
      "rule_id": "MBR_WIPER_RANSOMWARE",
      "target": "mbr_bootstrap",
      "severity": "CRITICAL",
      "unknown_bootloader_only": false,
      "description": "Destructive MBR wiper or ransomware screen replacing standard OS bootloader with fake repair screen / wiper loop",
      "patterns_hex": ["526570616972696e672066696c6573797374656d", "596f757220616374696f6e61626c652066696c65732061726520656e63727970746564", "43484b44534b20697320726570616972696e67", "31c08ed8b9000231c0aa"]
    },
    {
      "name": "Anomalous Direct Disk Write in MBR Code",
      "rule_id": "MBR_HEURISTIC_DISK_WRITE",
      "target": "mbr_bootstrap",
      "severity": "HIGH",
      "unknown_bootloader_only": true,
      "description": "Unrecognized MBR bootstrap code invokes BIOS INT 13h disk write routines (suspicious self-propagating bootkit)",
      "patterns_hex": ["b403cd13", "b443cd13"]
    },
    {
      "name": "GAPZ / Cidox VBR Bootkit",
      "rule_id": "VBR_BOOTKIT_GAPZ",
      "target": "vbr_sector",
      "severity": "CRITICAL",
      "unknown_bootloader_only": false,
      "description": "Partition VBR contains GAPZ/Cidox bootloader hook hijacking control flow before Windows kernel initialization",
      "patterns_hex": ["eb58905657538cc8"]
    }
  ]
}
EOF_MBR

# 4. Known rootkit file paths (presence under the target root is the indicator; mirrors G_BUILTIN_IOC)
echo "[+] Writing known rootkit file indicators..."
{ printf '{\n  "version": %s,\n' "${RULES_VERSION}"; cat << 'EOF_IOC'; } > "${RULES_DIR}/rootkit_file_iocs.json"
  "files": [
    {
      "name": "Jynx2 LD_PRELOAD Rootkit",
      "rule_id": "IOC_JYNX2",
      "description": "Jynx2 installs its hooking libraries under /XxJynx",
      "paths": [
        "/XxJynx/jynx2.so",
        "/XxJynx/reality.so"
      ]
    },
    {
      "name": "Reptile Rootkit",
      "rule_id": "IOC_REPTILE",
      "description": "Reptile keeps its control tools in its default /reptile directory",
      "paths": [
        "/reptile/reptile_cmd",
        "/reptile/reptile_shell",
        "/reptile/reptile_start"
      ]
    },
    {
      "name": "Kinsing Cryptojacker",
      "rule_id": "IOC_KINSING",
      "description": "Kinsing drops libsystem.so (preloaded to hide its miner) and its kdevtmpfsi miner",
      "paths": [
        "/etc/libsystem.so",
        "/var/tmp/kinsing",
        "/var/tmp/kdevtmpfsi",
        "/tmp/kinsing",
        "/tmp/kdevtmpfsi"
      ]
    },
    {
      "name": "Ebury OpenSSH Backdoor",
      "rule_id": "IOC_EBURY_LIBNS2",
      "description": "Ebury (Operation Windigo) loads its backdoor from libns2.so",
      "paths": [
        "/lib/libns2.so",
        "/lib64/libns2.so",
        "/lib/x86_64-linux-gnu/libns2.so",
        "/usr/lib64/libns2.so"
      ]
    },
    {
      "name": "SucKIT Rootkit",
      "rule_id": "IOC_SUCKIT",
      "description": "SucKIT replaces init and hides its files under these paths",
      "paths": [
        "/sbin/initsk12",
        "/sbin/initxrk",
        "/usr/share/locale/sk/.sk12"
      ]
    },
    {
      "name": "T0rn Rootkit",
      "rule_id": "IOC_T0RN",
      "description": "T0rn keeps its tools in hidden directories under /usr",
      "paths": [
        "/usr/src/.puta",
        "/usr/info/.t0rn"
      ]
    },
    {
      "name": "Phalanx2 Rootkit",
      "rule_id": "IOC_PHALANX2",
      "description": "Phalanx2 stores its configuration in /etc/khubd.p2",
      "paths": [
        "/etc/khubd.p2"
      ]
    }
  ]
}
EOF_IOC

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
else
    echo "[!] BOOTLE_RULES_SIGNING_KEY not set: existing .sig files kept; changed rules will be refused."
fi

echo "=== Rules Generated Successfully ==="
echo "Total DBX Rules: ${DBX_COUNT}"
echo "Total LKM Rules: 15"
echo "Total MBR Rules: 7"
echo "Total File IOC Rules: 7"
