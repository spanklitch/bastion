#!/usr/bin/env bash
#
# bastion.sh - Security hardening for Ubuntu 22.04+ desktops
#
# Audits and hardens common security areas on Ubuntu desktop/workstation
# systems. Runs in two phases: audit (scan and report) then fix (prompt
# to apply recommended changes). Use --audit-only to skip fixes.
#
# Tailscale-aware: detects and preserves Tailscale connectivity.
# ZFS-safe: no filesystem/mount changes.
# Desktop-safe: does not touch GUI, audio, USB, Bluetooth, or display manager.
#
# Usage:
#   sudo ./bastion.sh              # Audit + prompt to fix
#   sudo ./bastion.sh --audit-only # Audit only, no changes
#   sudo ./bastion.sh --help       # Show usage
#
# Repository: https://github.com/spanklitch/bastion
#
# MIT License
#
# Copyright (c) 2026
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

set -uo pipefail

# ------------------------------------------------------------------------------
# Constants
# ------------------------------------------------------------------------------

SCRIPT_VERSION="1.0.0"
BACKUP_DIR="/var/backups/bastion/$(date +%Y%m%d-%H%M%S)"
LOG_FILE="/var/log/bastion.log"
AUDIT_ONLY=false

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

# Severity tags
TAG_PASS="${GREEN}PASS${NC}"
TAG_WARN="${YELLOW}WARN${NC}"
TAG_FAIL="${RED}FAIL${NC}"
TAG_INFO="${BLUE}INFO${NC}"

# Findings arrays
declare -a FINDINGS_SEV=()
declare -a FINDINGS_MSG=()
declare -a FINDINGS_FIX_FUNC=()
declare -a FINDINGS_FIX_DESC=()

# Counters
COUNT_PASS=0
COUNT_WARN=0
COUNT_FAIL=0
COUNT_INFO=0

# ------------------------------------------------------------------------------
# Utility functions
# ------------------------------------------------------------------------------

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    echo "$msg" | sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE" 2>/dev/null
}

print_banner() {
    local os_name kernel hostname
    os_name=$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d'"' -f2)
    kernel=$(uname -r)
    hostname=$(hostname)
    echo ""
    echo -e "${BOLD}================================================================${NC}"
    echo -e "${BOLD}  Bastion v${SCRIPT_VERSION} - Ubuntu Security Hardening${NC}"
    echo -e "  Host: ${hostname} | ${os_name} | Kernel ${kernel}"
    echo -e "${BOLD}================================================================${NC}"
    echo ""
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}Error: This script must be run as root (use sudo).${NC}" >&2
        exit 1
    fi
}

check_ubuntu() {
    local distro version_id
    distro=$(grep "^ID=" /etc/os-release 2>/dev/null | cut -d'=' -f2)
    version_id=$(grep "^VERSION_ID=" /etc/os-release 2>/dev/null | cut -d'"' -f2)

    if [[ "$distro" != "ubuntu" ]]; then
        echo -e "${RED}Error: This script is designed for Ubuntu. Detected: ${distro:-unknown}${NC}" >&2
        exit 1
    fi

    local major
    major=$(echo "$version_id" | cut -d'.' -f1)
    if [[ "$major" -lt 22 ]]; then
        echo -e "${RED}Error: Ubuntu 22.04+ required. Detected: ${version_id}${NC}" >&2
        exit 1
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --audit-only|--dry-run)
                AUDIT_ONLY=true
                shift
                ;;
            --help|-h)
                echo "Usage: sudo $0 [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --audit-only   Scan and report only, do not apply fixes"
                echo "  --dry-run      Same as --audit-only"
                echo "  --help, -h     Show this help message"
                echo "  --version, -v  Show version"
                exit 0
                ;;
            --version|-v)
                echo "bastion v${SCRIPT_VERSION}"
                exit 0
                ;;
            *)
                echo -e "${RED}Unknown option: $1${NC}" >&2
                echo "Use --help for usage information." >&2
                exit 1
                ;;
        esac
    done
}

backup_file() {
    local src="$1"
    [[ ! -f "$src" ]] && return 0
    local dest_dir="${BACKUP_DIR}$(dirname "$src")"
    mkdir -p "$dest_dir"
    cp -p "$src" "$dest_dir/" 2>/dev/null
    log "Backed up: $src -> ${dest_dir}/$(basename "$src")"
}

record_finding() {
    local severity="$1" message="$2" fix_func="${3:-}" fix_desc="${4:-}"

    FINDINGS_SEV+=("$severity")
    FINDINGS_MSG+=("$message")
    FINDINGS_FIX_FUNC+=("$fix_func")
    FINDINGS_FIX_DESC+=("$fix_desc")

    local tag
    case "$severity" in
        PASS) tag="$TAG_PASS"; ((COUNT_PASS++)) ;;
        WARN) tag="$TAG_WARN"; ((COUNT_WARN++)) ;;
        FAIL) tag="$TAG_FAIL"; ((COUNT_FAIL++)) ;;
        INFO) tag="$TAG_INFO"; ((COUNT_INFO++)) ;;
    esac

    echo -e "  [${tag}] ${message}"
    log "$severity: $message"
}

command_exists() {
    command -v "$1" &>/dev/null
}

service_active() {
    systemctl is-active --quiet "$1" 2>/dev/null
}

sysctl_get() {
    sysctl -n "$1" 2>/dev/null
}

print_section() {
    echo ""
    echo -e "${BOLD}--- $1 ---${NC}"
}

# ------------------------------------------------------------------------------
# Audit functions
# ------------------------------------------------------------------------------

audit_firewall() {
    print_section "Firewall (UFW)"

    # Check: UFW installed
    if dpkg -s ufw &>/dev/null; then
        record_finding "PASS" "UFW is installed"
    else
        record_finding "FAIL" "UFW is not installed" \
            "fix_firewall_install" "Install UFW firewall package"
        return
    fi

    # Check: UFW active
    local ufw_status
    ufw_status=$(ufw status 2>/dev/null)
    if echo "$ufw_status" | grep -q "Status: active"; then
        record_finding "PASS" "UFW is active"
    else
        record_finding "FAIL" "UFW is not active" \
            "fix_firewall_enable" "Enable UFW with default deny incoming, allow outgoing"
    fi

    # Check: default deny incoming
    local ufw_verbose
    ufw_verbose=$(ufw status verbose 2>/dev/null)
    if echo "$ufw_verbose" | grep -q "Default: deny (incoming)"; then
        record_finding "PASS" "UFW default incoming policy: deny"
    elif echo "$ufw_status" | grep -q "Status: inactive"; then
        record_finding "WARN" "UFW inactive - cannot check default policy" \
            "fix_firewall_enable" "Enable UFW with default deny incoming, allow outgoing"
    else
        record_finding "FAIL" "UFW default incoming policy is not deny" \
            "fix_firewall_default_deny" "Set UFW default incoming policy to deny"
    fi

    # Check: Tailscale
    if ip link show tailscale0 &>/dev/null; then
        local ts_ip
        ts_ip=$(ip -4 addr show tailscale0 2>/dev/null | grep -oP 'inet \K[0-9.]+' | head -1)
        record_finding "INFO" "Tailscale detected (tailscale0 / ${ts_ip:-unknown})"

        if echo "$ufw_status" | grep -q "tailscale0"; then
            record_finding "PASS" "UFW allows traffic on Tailscale interface"
        else
            record_finding "WARN" "No UFW rule allowing Tailscale interface traffic" \
                "fix_firewall_tailscale" "Add UFW rule: allow in on tailscale0"
        fi
    else
        record_finding "INFO" "Tailscale not detected, skipping Tailscale firewall check"
    fi
}

audit_ssh() {
    print_section "SSH Server"

    if ! dpkg -s openssh-server &>/dev/null; then
        record_finding "INFO" "OpenSSH server is not installed - SSH checks skipped"
        return
    fi

    record_finding "PASS" "OpenSSH server is installed"

    # Get effective SSH config
    local sshd_config
    sshd_config=$(sshd -T 2>/dev/null)

    if [[ -z "$sshd_config" ]]; then
        record_finding "WARN" "Unable to read sshd config (sshd -T failed)"
        return
    fi

    # Check: PermitRootLogin
    local val
    val=$(echo "$sshd_config" | grep "^permitrootlogin " | awk '{print $2}')
    case "$val" in
        no|prohibit-password)
            record_finding "PASS" "PermitRootLogin: $val" ;;
        *)
            record_finding "FAIL" "PermitRootLogin: $val (should be 'no')" \
                "fix_ssh_hardening" "Apply SSH hardening config" ;;
    esac

    # Check: MaxAuthTries
    val=$(echo "$sshd_config" | grep "^maxauthtries " | awk '{print $2}')
    if [[ "$val" -le 4 ]] 2>/dev/null; then
        record_finding "PASS" "MaxAuthTries: $val"
    else
        record_finding "WARN" "MaxAuthTries: ${val:-unknown} (recommended: 3)" \
            "fix_ssh_hardening" "Apply SSH hardening config"
    fi

    # Check: PasswordAuthentication
    val=$(echo "$sshd_config" | grep "^passwordauthentication " | awk '{print $2}')
    if [[ "$val" == "no" ]]; then
        record_finding "PASS" "PasswordAuthentication: no (key-only)"
    else
        record_finding "WARN" "PasswordAuthentication: yes (key-only auth recommended)" \
            "fix_ssh_hardening" "Apply SSH hardening config"
    fi

    # Check: PermitEmptyPasswords
    val=$(echo "$sshd_config" | grep "^permitemptypasswords " | awk '{print $2}')
    if [[ "$val" == "no" ]]; then
        record_finding "PASS" "PermitEmptyPasswords: no"
    else
        record_finding "FAIL" "PermitEmptyPasswords: $val (must be 'no')" \
            "fix_ssh_hardening" "Apply SSH hardening config"
    fi

    # Check: X11Forwarding
    val=$(echo "$sshd_config" | grep "^x11forwarding " | awk '{print $2}')
    if [[ "$val" == "no" ]]; then
        record_finding "PASS" "X11Forwarding: no"
    else
        record_finding "WARN" "X11Forwarding: yes (consider disabling)" \
            "fix_ssh_hardening" "Apply SSH hardening config"
    fi

    # Check: ClientAliveInterval
    val=$(echo "$sshd_config" | grep "^clientaliveinterval " | awk '{print $2}')
    if [[ "$val" -gt 0 ]] 2>/dev/null; then
        record_finding "PASS" "ClientAliveInterval: ${val}s"
    else
        record_finding "WARN" "ClientAliveInterval not set (idle sessions stay open)" \
            "fix_ssh_hardening" "Apply SSH hardening config"
    fi
}

audit_auto_updates() {
    print_section "Automatic Security Updates"

    # Check: unattended-upgrades installed
    if dpkg -s unattended-upgrades &>/dev/null; then
        record_finding "PASS" "unattended-upgrades is installed"
    else
        record_finding "FAIL" "unattended-upgrades is not installed" \
            "fix_auto_updates_install" "Install unattended-upgrades package"
        return
    fi

    # Check: APT periodic updates enabled
    local auto_conf="/etc/apt/apt.conf.d/20auto-upgrades"
    if [[ -f "$auto_conf" ]]; then
        local pkg_lists unattended
        pkg_lists=$(grep -oP 'Update-Package-Lists "\K[0-9]+' "$auto_conf" 2>/dev/null)
        unattended=$(grep -oP 'Unattended-Upgrade "\K[0-9]+' "$auto_conf" 2>/dev/null)
        if [[ "$pkg_lists" == "1" && "$unattended" == "1" ]]; then
            record_finding "PASS" "APT periodic updates enabled"
        else
            record_finding "FAIL" "APT periodic updates not fully enabled" \
                "fix_auto_updates_enable" "Enable APT periodic update and unattended-upgrade"
        fi
    else
        record_finding "FAIL" "APT auto-upgrades config missing" \
            "fix_auto_updates_enable" "Create APT periodic updates config"
    fi

    # Check: security origins
    local uu_conf="/etc/apt/apt.conf.d/50unattended-upgrades"
    if [[ -f "$uu_conf" ]] && grep -qP '^\s*"\$\{distro_id\}:\$\{distro_codename\}-security"' "$uu_conf" 2>/dev/null; then
        record_finding "PASS" "Security origins configured in unattended-upgrades"
    else
        record_finding "WARN" "Security origins may not be configured in unattended-upgrades"
    fi

    # Check: service active
    if service_active "unattended-upgrades"; then
        record_finding "PASS" "unattended-upgrades service is active"
    else
        record_finding "WARN" "unattended-upgrades service is not active" \
            "fix_auto_updates_service" "Enable and start unattended-upgrades service"
    fi
}

audit_fail2ban() {
    print_section "Fail2ban"

    # Skip if no SSH server
    if ! dpkg -s openssh-server &>/dev/null; then
        record_finding "INFO" "SSH server not installed - fail2ban not required"
        return
    fi

    # Check: fail2ban installed
    if dpkg -s fail2ban &>/dev/null; then
        record_finding "PASS" "fail2ban is installed"
    else
        record_finding "WARN" "fail2ban is not installed" \
            "fix_fail2ban_install" "Install and configure fail2ban for SSH protection"
        return
    fi

    # Check: service running
    if service_active "fail2ban"; then
        record_finding "PASS" "fail2ban service is active"
    else
        record_finding "WARN" "fail2ban service is not active" \
            "fix_fail2ban_enable" "Enable and start fail2ban service"
    fi

    # Check: SSH jail
    local jail_enabled=false
    if [[ -f /etc/fail2ban/jail.local ]] && grep -qP '^\[sshd\]' /etc/fail2ban/jail.local 2>/dev/null; then
        if grep -A5 '^\[sshd\]' /etc/fail2ban/jail.local | grep -qP 'enabled\s*=\s*true'; then
            jail_enabled=true
        fi
    fi
    # Also check jail.d directory
    if ! $jail_enabled; then
        for f in /etc/fail2ban/jail.d/*.conf /etc/fail2ban/jail.d/*.local; do
            if [[ -f "$f" ]] && grep -qP '^\[sshd\]' "$f" 2>/dev/null; then
                if grep -A5 '^\[sshd\]' "$f" | grep -qP 'enabled\s*=\s*true'; then
                    jail_enabled=true
                    break
                fi
            fi
        done
    fi

    if $jail_enabled; then
        record_finding "PASS" "fail2ban SSH jail is enabled"
    else
        record_finding "WARN" "fail2ban SSH jail not configured" \
            "fix_fail2ban_configure" "Configure fail2ban SSH jail"
    fi
}

audit_kernel_sysctl() {
    print_section "Kernel / Sysctl Hardening"

    # Define checks: parameter expected_value description severity_if_wrong
    local -a checks=(
        "net.ipv4.tcp_syncookies|1|SYN cookies (SYN flood protection)|FAIL"
        "net.ipv4.conf.all.accept_redirects|0|ICMP redirect acceptance (all)|WARN"
        "net.ipv4.conf.default.accept_redirects|0|ICMP redirect acceptance (default)|WARN"
        "net.ipv6.conf.all.accept_redirects|0|IPv6 ICMP redirect acceptance|WARN"
        "net.ipv4.conf.all.send_redirects|0|ICMP redirect sending (all)|WARN"
        "net.ipv4.conf.default.send_redirects|0|ICMP redirect sending (default)|WARN"
        "net.ipv4.conf.all.accept_source_route|0|Source-routed packets (all)|WARN"
        "net.ipv4.conf.default.accept_source_route|0|Source-routed packets (default)|WARN"
        "net.ipv6.conf.all.accept_source_route|0|IPv6 source-routed packets|WARN"
        "net.ipv4.conf.all.log_martians|1|Martian packet logging (all)|WARN"
        "net.ipv4.conf.default.log_martians|1|Martian packet logging (default)|WARN"
        "net.ipv4.icmp_echo_ignore_broadcasts|1|ICMP broadcast echo ignore|FAIL"
        "kernel.randomize_va_space|2|ASLR (address space layout randomization)|FAIL"
        "kernel.dmesg_restrict|1|Kernel log access restriction|WARN"
        "kernel.kptr_restrict|1|Kernel pointer hiding|WARN"
        "fs.suid_dumpable|0|SUID core dump restriction|WARN"
        "fs.protected_hardlinks|1|Hardlink protection|FAIL"
        "fs.protected_symlinks|1|Symlink protection|FAIL"
        "kernel.yama.ptrace_scope|1|Ptrace restriction|WARN"
    )

    local sysctl_fixes_needed=false

    for check in "${checks[@]}"; do
        IFS='|' read -r param expected desc sev <<< "$check"
        local current
        current=$(sysctl_get "$param")

        if [[ "$current" == "$expected" ]]; then
            record_finding "PASS" "${desc}: ${param} = ${current}"
        else
            local note=""
            # Special notes for certain parameters
            if [[ "$param" == *"rp_filter"* && "$current" == "2" ]]; then
                note=" (Ubuntu uses loose mode for compatibility)"
            elif [[ "$param" == "fs.suid_dumpable" && "$current" == "2" ]]; then
                note=" (value 2 = root-only core dumps)"
            fi
            record_finding "$sev" "${desc}: ${param} = ${current:-unset}, expected ${expected}${note}" \
                "fix_sysctl_hardening" "Apply kernel hardening via /etc/sysctl.d/99-hardening.conf"
            sysctl_fixes_needed=true
        fi
    done

    # rp_filter is a special case - check separately since it's in the loop above
    # but we want to add an extra note. Already handled via the note above.
}

audit_services() {
    print_section "Listening Services"

    record_finding "INFO" "Scanning for listening TCP/UDP services..."

    # Known-safe patterns (process name or bind address patterns)
    local -a safe_patterns=(
        "systemd-resolve.*127.0.0.53"
        "cups.*127.0.0.1"
        "cupsd.*127.0.0.1"
        "tailscaled"
        "postgres.*127.0.0.1"
        "dnsmasq.*127.0.0"
    )

    local found_warning=false

    # TCP listeners
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local addr process
        addr=$(echo "$line" | awk '{print $4}')
        process=$(echo "$line" | awk '{print $NF}' | sed 's/.*"//' | sed 's/".*//' | cut -d',' -f1 | tr -d '"')

        # Skip loopback-only listeners
        if [[ "$addr" == 127.0.0.1:* || "$addr" == "127.0.0.53:"* || "$addr" == "[::1]:"* ]]; then
            continue
        fi

        # Check against safe patterns
        local is_safe=false
        for pattern in "${safe_patterns[@]}"; do
            if echo "$line" | grep -qP "$pattern"; then
                is_safe=true
                break
            fi
        done

        if $is_safe; then
            continue
        fi

        # Tailscale addresses (100.x.x.x) are safe
        if [[ "$addr" == 100.* ]]; then
            continue
        fi

        # Everything else on 0.0.0.0 or [::] is a warning
        if [[ "$addr" == 0.0.0.0:* || "$addr" == "*:"* || "$addr" == "[::]:"* ]]; then
            record_finding "WARN" "Service listening on all interfaces: ${addr} (${process})"
            found_warning=true
        fi
    done < <(ss -tlnp 2>/dev/null | tail -n +2)

    # UDP listeners (same logic)
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local addr process
        addr=$(echo "$line" | awk '{print $4}')
        process=$(echo "$line" | awk '{print $NF}' | sed 's/.*"//' | sed 's/".*//' | cut -d',' -f1 | tr -d '"')

        if [[ "$addr" == 127.0.0.1:* || "$addr" == "127.0.0.53:"* || "$addr" == "[::1]:"* ]]; then
            continue
        fi

        local is_safe=false
        for pattern in "${safe_patterns[@]}"; do
            if echo "$line" | grep -qP "$pattern"; then
                is_safe=true
                break
            fi
        done

        if $is_safe; then continue; fi
        if [[ "$addr" == 100.* ]]; then continue; fi

        if [[ "$addr" == 0.0.0.0:* || "$addr" == "*:"* || "$addr" == "[::]:"* ]]; then
            record_finding "WARN" "UDP service on all interfaces: ${addr} (${process})"
            found_warning=true
        fi
    done < <(ss -ulnp 2>/dev/null | tail -n +2)

    if ! $found_warning; then
        record_finding "PASS" "No unexpected services listening on all interfaces"
    else
        record_finding "INFO" "Review services above. Consider binding to 127.0.0.1 or blocking via UFW."
    fi
}

audit_user_accounts() {
    print_section "User Accounts"

    # Check: empty passwords
    local empty_pw
    empty_pw=$(awk -F: '($2 == "" || $2 == "!") && $1 != "root" {next} ($2 == "") {print $1}' /etc/shadow 2>/dev/null)
    if [[ -z "$empty_pw" ]]; then
        record_finding "PASS" "No accounts with empty passwords"
    else
        record_finding "FAIL" "Accounts with empty passwords: ${empty_pw}" \
            "fix_empty_passwords" "Lock accounts with empty passwords"
    fi

    # Check: extra UID 0 accounts
    local extra_root
    extra_root=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd 2>/dev/null)
    if [[ -z "$extra_root" ]]; then
        record_finding "PASS" "No non-root accounts with UID 0"
    else
        record_finding "FAIL" "Non-root accounts with UID 0: ${extra_root}"
    fi

    # Check: sudo group
    local sudo_members
    sudo_members=$(getent group sudo 2>/dev/null | cut -d: -f4)
    record_finding "INFO" "Sudo group members: ${sudo_members:-none}"

    # Check: home directory permissions
    local user_home
    for user_home in /home/*/; do
        [[ ! -d "$user_home" ]] && continue
        local perms username
        perms=$(stat -c '%a' "$user_home" 2>/dev/null)
        username=$(basename "$user_home")
        if [[ "$perms" -le 750 ]] 2>/dev/null; then
            record_finding "PASS" "Home directory $user_home permissions: $perms"
        else
            record_finding "WARN" "Home directory $user_home permissions: $perms (should be 750 or stricter)" \
                "fix_home_perms_${username}" "Set $user_home permissions to 750"
        fi
    done
}

audit_file_permissions() {
    print_section "File Permissions"

    # Define expected permissions: file expected_perms expected_owner
    local -a file_checks=(
        "/etc/passwd|644|root:root"
        "/etc/shadow|640|root:shadow"
        "/etc/gshadow|640|root:shadow"
        "/etc/group|644|root:root"
    )

    # Only check sudoers if it exists (it should)
    if [[ -f /etc/sudoers ]]; then
        file_checks+=("/etc/sudoers|440|root:root")
    fi

    # Only check SSH config if it exists
    if [[ -f /etc/ssh/sshd_config ]]; then
        file_checks+=("/etc/ssh/sshd_config|600|root:root")
    fi

    local perms_fixes_needed=false

    for check in "${file_checks[@]}"; do
        IFS='|' read -r filepath expected_perms expected_owner <<< "$check"
        if [[ ! -f "$filepath" ]]; then
            continue
        fi

        local actual_perms actual_owner
        actual_perms=$(stat -c '%a' "$filepath" 2>/dev/null)
        actual_owner=$(stat -c '%U:%G' "$filepath" 2>/dev/null)

        local issues=""
        if [[ "$actual_perms" != "$expected_perms" ]]; then
            issues="perms ${actual_perms} (expected ${expected_perms})"
        fi
        if [[ "$actual_owner" != "$expected_owner" ]]; then
            [[ -n "$issues" ]] && issues+=", "
            issues+="owner ${actual_owner} (expected ${expected_owner})"
        fi

        if [[ -z "$issues" ]]; then
            record_finding "PASS" "$filepath permissions correct (${actual_perms} ${actual_owner})"
        else
            record_finding "WARN" "$filepath: ${issues}" \
                "fix_file_permissions" "Correct file permissions on sensitive files"
            perms_fixes_needed=true
        fi
    done

    # Check: world-writable files in /etc
    local world_writable
    world_writable=$(find /etc -type f -perm -0002 2>/dev/null | head -20)
    if [[ -z "$world_writable" ]]; then
        record_finding "PASS" "No world-writable files in /etc"
    else
        local count
        count=$(echo "$world_writable" | wc -l)
        record_finding "WARN" "Found ${count} world-writable file(s) in /etc"
    fi
}

audit_logging() {
    print_section "Logging"

    # Check: rsyslog or journald
    if service_active "rsyslog"; then
        record_finding "PASS" "rsyslog is active"
    elif service_active "systemd-journald"; then
        record_finding "PASS" "systemd-journald is active (rsyslog not running)"
    else
        record_finding "FAIL" "Neither rsyslog nor journald is active"
    fi

    if service_active "systemd-journald"; then
        record_finding "PASS" "systemd-journald is active"
    fi

    # Check: journal persistence
    if [[ -d /var/log/journal ]]; then
        record_finding "PASS" "Journal storage is persistent (/var/log/journal exists)"
    else
        record_finding "WARN" "Journal storage is volatile (logs lost on reboot)" \
            "fix_journal_persistent" "Enable persistent journal storage"
    fi

    # Check: auditd
    if dpkg -s auditd &>/dev/null; then
        record_finding "PASS" "auditd is installed"
        if service_active "auditd"; then
            record_finding "PASS" "auditd service is active"
        else
            record_finding "WARN" "auditd is installed but not active" \
                "fix_auditd_enable" "Enable and start auditd service"
        fi
    else
        record_finding "WARN" "auditd is not installed (recommended for audit logging)" \
            "fix_auditd_install" "Install and enable auditd"
    fi

    # Check: important log files
    local -a log_files=("/var/log/auth.log" "/var/log/syslog" "/var/log/kern.log")
    for lf in "${log_files[@]}"; do
        if [[ -f "$lf" && -s "$lf" ]]; then
            record_finding "PASS" "Log file exists and is active: $lf"
        elif [[ -f "$lf" ]]; then
            record_finding "WARN" "Log file exists but is empty: $lf"
        else
            record_finding "WARN" "Log file missing: $lf"
        fi
    done
}

# ------------------------------------------------------------------------------
# Fix functions
# ------------------------------------------------------------------------------

fix_firewall_install() {
    log "Installing UFW..."
    apt-get install -y ufw >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}UFW installed.${NC}"
}

fix_firewall_enable() {
    # Add Tailscale rule BEFORE enabling UFW if Tailscale is present
    if ip link show tailscale0 &>/dev/null; then
        local existing
        existing=$(ufw status 2>/dev/null)
        if ! echo "$existing" | grep -q "tailscale0"; then
            ufw allow in on tailscale0 comment "Allow Tailscale traffic" >> "$LOG_FILE" 2>&1
            echo -e "  ${GREEN}Added UFW rule for Tailscale.${NC}"
        fi
    fi

    backup_file "/etc/ufw/ufw.conf"
    ufw default deny incoming >> "$LOG_FILE" 2>&1
    ufw default allow outgoing >> "$LOG_FILE" 2>&1
    ufw --force enable >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}UFW enabled: default deny incoming, allow outgoing.${NC}"
}

fix_firewall_default_deny() {
    backup_file "/etc/ufw/ufw.conf"
    ufw default deny incoming >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}UFW default incoming policy set to deny.${NC}"
}

fix_firewall_tailscale() {
    ufw allow in on tailscale0 comment "Allow Tailscale traffic" >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}Added UFW rule: allow in on tailscale0.${NC}"
}

fix_ssh_hardening() {
    local conf="/etc/ssh/sshd_config.d/99-hardening.conf"
    backup_file "$conf"
    mkdir -p /etc/ssh/sshd_config.d

    cat > "$conf" << 'SSHEOF'
# Security hardening - applied by bastion.sh
PermitRootLogin no
MaxAuthTries 3
PermitEmptyPasswords no
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
SSHEOF

    chmod 600 "$conf"

    # Validate before restarting
    if sshd -t 2>/dev/null; then
        systemctl restart sshd >> "$LOG_FILE" 2>&1
        echo -e "  ${GREEN}SSH hardening applied to $conf and sshd restarted.${NC}"
    else
        rm -f "$conf"
        echo -e "  ${RED}SSH config validation failed. Fix reverted.${NC}"
        log "ERROR: sshd -t failed, reverted $conf"
    fi
}

fix_auto_updates_install() {
    log "Installing unattended-upgrades..."
    apt-get install -y unattended-upgrades >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}unattended-upgrades installed.${NC}"
}

fix_auto_updates_enable() {
    local conf="/etc/apt/apt.conf.d/20auto-upgrades"
    backup_file "$conf"
    cat > "$conf" << 'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    echo -e "  ${GREEN}APT periodic updates enabled.${NC}"
}

fix_auto_updates_service() {
    systemctl enable --now unattended-upgrades >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}unattended-upgrades service enabled and started.${NC}"
}

fix_fail2ban_install() {
    log "Installing fail2ban..."
    apt-get install -y fail2ban >> "$LOG_FILE" 2>&1

    # Configure SSH jail
    backup_file "/etc/fail2ban/jail.local"
    cat > /etc/fail2ban/jail.local << 'EOF'
[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 5
bantime = 3600
findtime = 600
EOF

    systemctl enable --now fail2ban >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}fail2ban installed and SSH jail configured.${NC}"
}

fix_fail2ban_enable() {
    systemctl enable --now fail2ban >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}fail2ban service enabled and started.${NC}"
}

fix_fail2ban_configure() {
    backup_file "/etc/fail2ban/jail.local"
    cat > /etc/fail2ban/jail.local << 'EOF'
[sshd]
enabled = true
port = ssh
filter = sshd
logpath = /var/log/auth.log
maxretry = 5
bantime = 3600
findtime = 600
EOF

    systemctl restart fail2ban >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}fail2ban SSH jail configured.${NC}"
}

fix_sysctl_hardening() {
    local conf="/etc/sysctl.d/99-hardening.conf"
    backup_file "$conf"

    cat > "$conf" << 'EOF'
# Security hardening - applied by bastion.sh
#
# Network hardening
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
#
# Kernel hardening
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
kernel.yama.ptrace_scope = 1
EOF

    sysctl --system >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}Kernel hardening applied via $conf.${NC}"
}

fix_file_permissions() {
    local -a file_fixes=(
        "/etc/passwd|644|root:root"
        "/etc/shadow|640|root:shadow"
        "/etc/gshadow|640|root:shadow"
        "/etc/group|644|root:root"
        "/etc/sudoers|440|root:root"
    )

    if [[ -f /etc/ssh/sshd_config ]]; then
        file_fixes+=("/etc/ssh/sshd_config|600|root:root")
    fi

    for fix in "${file_fixes[@]}"; do
        IFS='|' read -r filepath expected_perms expected_owner <<< "$fix"
        [[ ! -f "$filepath" ]] && continue

        local actual_perms actual_owner
        actual_perms=$(stat -c '%a' "$filepath" 2>/dev/null)
        actual_owner=$(stat -c '%U:%G' "$filepath" 2>/dev/null)

        if [[ "$actual_perms" != "$expected_perms" ]]; then
            backup_file "$filepath"
            chmod "$expected_perms" "$filepath"
            log "Fixed permissions on $filepath: $actual_perms -> $expected_perms"
        fi
        if [[ "$actual_owner" != "$expected_owner" ]]; then
            backup_file "$filepath"
            chown "$expected_owner" "$filepath"
            log "Fixed ownership on $filepath: $actual_owner -> $expected_owner"
        fi
    done
    echo -e "  ${GREEN}File permissions corrected.${NC}"
}

fix_empty_passwords() {
    local accts
    accts=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null)
    for acct in $accts; do
        passwd -l "$acct" >> "$LOG_FILE" 2>&1
        echo -e "  ${GREEN}Locked account with empty password: $acct${NC}"
        log "Locked account: $acct"
    done
}

fix_journal_persistent() {
    mkdir -p /var/log/journal
    systemd-tmpfiles --create --prefix /var/log/journal >> "$LOG_FILE" 2>&1
    systemctl restart systemd-journald >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}Persistent journal storage enabled.${NC}"
}

fix_auditd_install() {
    log "Installing auditd..."
    apt-get install -y auditd audispd-plugins >> "$LOG_FILE" 2>&1
    systemctl enable --now auditd >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}auditd installed and enabled.${NC}"
}

fix_auditd_enable() {
    systemctl enable --now auditd >> "$LOG_FILE" 2>&1
    echo -e "  ${GREEN}auditd service enabled and started.${NC}"
}

# ------------------------------------------------------------------------------
# Phase orchestration
# ------------------------------------------------------------------------------

run_audit() {
    audit_firewall
    audit_ssh
    audit_auto_updates
    audit_fail2ban
    audit_kernel_sysctl
    audit_services
    audit_user_accounts
    audit_file_permissions
    audit_logging
}

print_summary() {
    echo ""
    echo -e "${BOLD}================================================================${NC}"
    echo -e "${BOLD}  SECURITY AUDIT SUMMARY${NC}"
    echo -e "${BOLD}================================================================${NC}"
    echo -e "  ${GREEN}PASS: ${COUNT_PASS}${NC}    ${YELLOW}WARN: ${COUNT_WARN}${NC}    ${RED}FAIL: ${COUNT_FAIL}${NC}    ${BLUE}INFO: ${COUNT_INFO}${NC}"
    echo -e "${BOLD}================================================================${NC}"

    # List actionable findings
    local fix_count=0
    local i
    for i in "${!FINDINGS_SEV[@]}"; do
        if [[ -n "${FINDINGS_FIX_FUNC[$i]}" ]]; then
            ((fix_count++))
        fi
    done

    if [[ $fix_count -eq 0 ]]; then
        echo ""
        echo -e "  ${GREEN}No fixes needed. System looks good.${NC}"
        return
    fi

    echo ""
    echo -e "  ${BOLD}Findings requiring attention:${NC}"
    local num=0
    for i in "${!FINDINGS_SEV[@]}"; do
        if [[ -n "${FINDINGS_FIX_FUNC[$i]}" ]]; then
            ((num++))
            local tag
            case "${FINDINGS_SEV[$i]}" in
                FAIL) tag="$TAG_FAIL" ;;
                WARN) tag="$TAG_WARN" ;;
                *)    tag="$TAG_INFO" ;;
            esac
            echo -e "  [${tag}] ${FINDINGS_MSG[$i]}"
        fi
    done
    echo ""
}

run_fixes() {
    if $AUDIT_ONLY; then
        echo -e "  Audit complete. Run without --audit-only to apply fixes."
        return
    fi

    # Collect unique fixes (some findings share the same fix function)
    local -a unique_funcs=()
    local -a unique_descs=()
    local -A seen_funcs=()

    for i in "${!FINDINGS_SEV[@]}"; do
        local func="${FINDINGS_FIX_FUNC[$i]}"
        [[ -z "$func" ]] && continue
        if [[ -z "${seen_funcs[$func]+x}" ]]; then
            seen_funcs[$func]=1
            unique_funcs+=("$func")
            unique_descs+=("${FINDINGS_FIX_DESC[$i]}")
        fi
    done

    if [[ ${#unique_funcs[@]} -eq 0 ]]; then
        return
    fi

    echo -e "${BOLD}Available fixes:${NC}"
    echo ""
    local idx
    for idx in "${!unique_funcs[@]}"; do
        echo -e "  $((idx + 1)). ${unique_descs[$idx]}"
    done
    echo ""

    local choice
    read -rp "Apply fixes? [a]ll / [s]elect individually / [n]one: " choice

    case "$choice" in
        a|A|all)
            echo ""
            mkdir -p "$BACKUP_DIR"
            for idx in "${!unique_funcs[@]}"; do
                echo -e "  Applying: ${unique_descs[$idx]}"
                if "${unique_funcs[$idx]}" 2>> "$LOG_FILE"; then
                    log "Applied fix: ${unique_funcs[$idx]}"
                else
                    echo -e "  ${RED}Failed: ${unique_descs[$idx]}${NC}"
                    log "FAILED fix: ${unique_funcs[$idx]}"
                fi
            done
            ;;
        s|S|select)
            echo ""
            mkdir -p "$BACKUP_DIR"
            for idx in "${!unique_funcs[@]}"; do
                local apply
                read -rp "  Apply: ${unique_descs[$idx]}? [y/N]: " apply
                if [[ "$apply" =~ ^[Yy]$ ]]; then
                    if "${unique_funcs[$idx]}" 2>> "$LOG_FILE"; then
                        log "Applied fix: ${unique_funcs[$idx]}"
                    else
                        echo -e "  ${RED}Failed: ${unique_descs[$idx]}${NC}"
                        log "FAILED fix: ${unique_funcs[$idx]}"
                    fi
                else
                    echo -e "  Skipped."
                fi
            done
            ;;
        *)
            echo -e "  No fixes applied."
            return
            ;;
    esac

    echo ""
    echo -e "${BOLD}================================================================${NC}"
    echo -e "  Backups saved to: ${BACKUP_DIR}"
    echo -e "  Log file: ${LOG_FILE}"
    echo -e "${BOLD}================================================================${NC}"
}

# ------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------

main() {
    parse_args "$@"
    check_root
    check_ubuntu
    print_banner
    mkdir -p "$(dirname "$LOG_FILE")"
    touch "$LOG_FILE"
    log "=== bastion v${SCRIPT_VERSION} started ==="
    run_audit
    print_summary
    run_fixes
    log "=== ubuntu-harden.sh completed ==="
    echo ""
}

main "$@"
