#!/usr/bin/env bash
# Salarvand UFW Manager
# Safe SSH-aware firewall management for Debian/Ubuntu.
set -Eeuo pipefail
export LC_ALL=C

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() {
    local level="$1"
    shift
    case "$level" in
        INFO)    echo -e "${BLUE}[INFO]${NC} $*" ;;
        SUCCESS) echo -e "${GREEN}[OK]${NC} $*" ;;
        WARNING) echo -e "${YELLOW}[WARNING]${NC} $*" ;;
        ERROR)   echo -e "${RED}[ERROR]${NC} $*" >&2 ;;
        *)       echo -e "$*" ;;
    esac
}

valid_port() {
    local port="${1:-}"
    [[ "$port" =~ ^[0-9]+$ ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 ))
}

require_root() {
    if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        log ERROR "This script must be run as root. Use: sudo bash ufw.sh"
        exit 1
    fi
}

ufw_is_active() {
    ufw status 2>/dev/null | grep -q '^Status: active'
}

# Return every port on which sshd is expected to listen. The port from the
# current SSH session is included so a custom/runtime configuration cannot
# accidentally lock the administrator out.
detect_ssh_ports() {
    local ports=() port
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        port=$(awk '{print $4}' <<<"$SSH_CONNECTION")
        valid_port "$port" && ports+=("$port")
    fi

    local sshd_bin=""
    if command -v sshd >/dev/null 2>&1; then
        sshd_bin=$(command -v sshd)
    elif [[ -x /usr/sbin/sshd ]]; then
        sshd_bin=/usr/sbin/sshd
    fi

    if [[ -n "$sshd_bin" ]]; then
        while read -r port; do
            valid_port "$port" && ports+=("$port")
        done < <("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" {print $2}' || true)
    fi

    if [[ -r /etc/ssh/sshd_config ]]; then
        while read -r port; do
            valid_port "$port" && ports+=("$port")
        done < <(
            awk '
                /^[[:space:]]*Include[[:space:]]/ { next }
                /^[[:space:]]*#/ { next }
                tolower($1) == "port" && $2 ~ /^[0-9]+$/ { print $2 }
            ' /etc/ssh/sshd_config 2>/dev/null || true
        )
    fi

    if [[ ${#ports[@]} -eq 0 ]]; then
        ports=(22)
    fi
    printf '%s\n' "${ports[@]}" | sort -nu
}

install_packages() {
    local need_update=0
    if ! command -v ufw >/dev/null 2>&1; then
        need_update=1
    fi
    if ! command -v ss >/dev/null 2>&1; then
        need_update=1
    fi

    if (( need_update )); then
        log INFO "Installing required firewall packages (apt output is shown below)..."
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y ufw iproute2
    fi
}

allow_ssh_port() {
    local port="$1"
    if ! valid_port "$port"; then
        log ERROR "Invalid SSH port: $port"
        return 1
    fi
    ufw allow "${port}/tcp" comment 'Salarvand - allow SSH' >/dev/null
    log SUCCESS "UFW allows SSH on ${port}/tcp"
}

ensure_ssh_rules() {
    local port found=1
    while read -r port; do
        valid_port "$port" || continue
        allow_ssh_port "$port"
        found=0
    done < <(detect_ssh_ports)
    return "$found"
}

enable_ufw_safely() {
    log INFO "Adding SSH allow rules before enabling UFW..."
    ensure_ssh_rules || {
        log ERROR "Could not determine an SSH port; UFW was not enabled."
        return 1
    }
    ufw --force enable
    log SUCCESS "UFW is enabled and the detected SSH port(s) are allowed."
}

show_ports() {
    clear
    echo -e "${YELLOW}Active System Ports:${NC}"
    echo "--------------------------------"
    if command -v ss >/dev/null 2>&1; then
        ss -H -tulpn 2>/dev/null | awk '
            {
                proto=$1
                local=$5
                proc=$7
                n=split(local, a, ":")
                port=a[n]
                gsub(/[^0-9].*/, "", port)
                if (port ~ /^[0-9]+$/) {
                    sub(/.*users:\(\("/, "", proc)
                    split(proc, p, "\"")
                    printf "%s/%s %s\n", port, proto, p[1]
                }
            }
        ' | sort -t/ -k1,1n -u | while read -r endpoint program; do
            printf "Port: ${BLUE}%-12s${NC} Program: ${YELLOW}%s${NC}\n" "$endpoint" "${program:-unknown}"
        done
    else
        log WARNING "The 'ss' command is unavailable."
    fi

    echo -e "\n${YELLOW}UFW Rules:${NC}"
    echo "--------------------------------"
    local counter=1 line
    while read -r line; do
        printf "${GREEN}%3d${NC} │ %s\n" "$counter" "$line"
        ((counter += 1))
    done < <(ufw status 2>/dev/null | grep 'ALLOW' | grep -v '(v6)' || true)

    if ufw_is_active; then
        echo -e "\nFirewall Status: ${GREEN}Active${NC}"
    else
        echo -e "\nFirewall Status: ${RED}Inactive${NC}"
    fi
}

add_port() {
    clear
    echo -e "${YELLOW}Add New Port${NC}"
    local port proto
    read -r -p "Enter port number (1-65535): " port
    if ! valid_port "$port"; then
        log ERROR "Invalid port number."
        return 1
    fi

    echo -e "\n1) TCP\n2) UDP\n3) Both TCP and UDP"
    read -r -p "Select protocol (1-3): " proto
    case "$proto" in
        1) ufw allow "${port}/tcp"; log SUCCESS "Added ${port}/tcp" ;;
        2) ufw allow "${port}/udp"; log SUCCESS "Added ${port}/udp" ;;
        3) ufw allow "${port}/tcp"; ufw allow "${port}/udp"; log SUCCESS "Added ${port}/tcp and ${port}/udp" ;;
        *) log ERROR "Invalid selection" ;;
    esac
}

update_ports() {
    clear
    echo -e "${YELLOW}Updating firewall ports...${NC}"
    ensure_ssh_rules || true

    local added=0 proto local_addr port
    while read -r proto _state _rq _sq local_addr _rest; do
        [[ "$proto" == "tcp" || "$proto" == "udp" ]] || continue
        port="${local_addr##*:}"
        port="${port%%[^0-9]*}"
        valid_port "$port" || continue
        if ! ufw status 2>/dev/null | grep -Eq "^${port}/${proto}([[:space:]]|$)"; then
            log INFO "Adding ${port}/${proto}"
            ufw allow "${port}/${proto}" >/dev/null
            ((added += 1))
        fi
    done < <(ss -H -tulpn 2>/dev/null || true)

    log SUCCESS "Port update complete. Added ${added} rule(s)."
}

delete_rules() {
    clear
    echo -e "${RED}WARNING: This will delete all UFW rules!${NC}"
    local confirm was_active=1
    read -r -p "Are you sure? (y/N): " confirm
    if [[ "$confirm" != [yY] ]]; then
        log WARNING "Operation cancelled."
        return 0
    fi

    if ufw_is_active; then
        was_active=0
    fi
    ufw --force reset
    # A reset must never leave an active SSH service without an allow rule.
    ensure_ssh_rules || true
    if (( was_active == 0 )); then
        ufw --force enable
        log SUCCESS "Rules were reset; SSH access was restored and UFW re-enabled."
    else
        log SUCCESS "Rules were reset; SSH allow rule(s) were added while UFW remains disabled."
    fi
}

toggle_ufw() {
    if ufw_is_active; then
        echo -e "${YELLOW}Stopping UFW...${NC}"
        ufw disable
        log WARNING "UFW is now disabled."
    else
        echo -e "${YELLOW}Starting UFW safely...${NC}"
        enable_ufw_safely
    fi
}

show_menu() {
    while true; do
        clear
        echo -e "${BLUE}=== Salarvand UFW Manager ===${NC}"
        echo -e "${YELLOW}1)${NC} Show Ports & Rules"
        echo -e "${YELLOW}2)${NC} Add Port"
        echo -e "${YELLOW}3)${NC} Auto-Update Ports"
        echo -e "${GREEN}4)${NC} Enable/Disable UFW Safely"
        echo -e "${RED}5)${NC} Delete All Rules"
        echo -e "${BLUE}0)${NC} Exit"
        echo
        local choice
        read -r -p "Select option: " choice
        case "$choice" in
            1) show_ports; read -r -p "Press Enter to continue..." ;;
            2) add_port; read -r -p "Press Enter to continue..." ;;
            3) update_ports; read -r -p "Press Enter to continue..." ;;
            4) toggle_ufw; read -r -p "Press Enter to continue..." ;;
            5) delete_rules; read -r -p "Press Enter to continue..." ;;
            0) clear; echo -e "${GREEN}Goodbye!${NC}"; exit 0 ;;
            *) log ERROR "Invalid option"; sleep 1 ;;
        esac
    done
}

usage() {
    cat <<'EOF'
Usage:
  ufw.sh                         Open the interactive manager
  ufw.sh --allow-ssh-port PORT  Install UFW if needed and allow PORT/tcp (repeatable)
  ufw.sh --prepare-ssh          Allow all currently detected SSH ports
  ufw.sh --status               Show UFW status
  ufw.sh --help                 Show this help

--allow-ssh-port and --prepare-ssh do not enable UFW. This lets callers add
rules safely before enabling the firewall.
EOF
}

main() {
    local ssh_ports=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --allow-ssh-port)
                [[ $# -ge 2 ]] || { log ERROR "--allow-ssh-port requires a port"; exit 2; }
                valid_port "$2" || { log ERROR "Invalid port: $2"; exit 2; }
                ssh_ports+=("$2")
                shift 2
                ;;
            --prepare-ssh)
                while read -r port; do ssh_ports+=("$port"); done < <(detect_ssh_ports)
                shift
                ;;
            --status)
                require_root
                ufw status verbose
                return 0
                ;;
            --help|-h)
                usage
                return 0
                ;;
            *)
                log ERROR "Unknown option: $1"
                usage
                exit 2
                ;;
        esac
    done

    require_root
    install_packages

    if [[ ${#ssh_ports[@]} -gt 0 ]]; then
        local port
        while read -r port; do
            allow_ssh_port "$port"
        done < <(printf '%s\n' "${ssh_ports[@]}" | sort -nu)
        log SUCCESS "SSH firewall preparation completed. UFW was not enabled."
        return 0
    fi

    show_menu
}

if [[ "${UFW_LIB:-0}" != "1" ]]; then
    main "$@"
fi