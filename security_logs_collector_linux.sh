#!/usr/bin/env bash
# =============================================================================
#  security_logs_collector_linux.sh
#  Linux Security & Forensic Log Collector
#  Designed for malware incident response and forensic analysis.
#  Collects system info, logs, processes, network state, persistence
#  mechanisms, browser data, and recent activity — then archives everything
#  into a timestamped ZIP on the current user's Desktop (or /tmp if no Desktop).
#
#  Usage:  sudo bash security_logs_collector_linux.sh
#  Output: ~/Desktop/SecurityLogs_HOSTNAME_YYYYMMDD_HHMMSS.zip
#          (or /tmp/SecurityLogs_... if no Desktop exists)
# =============================================================================

set -euo pipefail

# ── Colour output ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()    { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
section() { echo -e "\n${RED}══ $* ══${NC}"; }

# ── Root check ───────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    warn "This script should be run as root for complete log access."
    warn "Re-running with sudo..."
    exec sudo bash "$0" "$@"
fi

# ── Output paths ─────────────────────────────────────────────────────────────
HOSTNAME_VAL=$(hostname -s 2>/dev/null || echo "unknown")
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
COLLECTION_NAME="SecurityLogs_${HOSTNAME_VAL}_${TIMESTAMP}"

DESKTOP="${HOME}/Desktop"
[[ -d "$DESKTOP" ]] || DESKTOP="/tmp"

WORKDIR=$(mktemp -d "/tmp/${COLLECTION_NAME}.XXXXXX")
OUTDIR="${WORKDIR}/${COLLECTION_NAME}"
mkdir -p "$OUTDIR"

info "Collection directory: $OUTDIR"
info "Final archive will be saved to: ${DESKTOP}/${COLLECTION_NAME}.zip"

# ── Helper ───────────────────────────────────────────────────────────────────
run() {
    # run <output_file> <command...>
    local outfile="$1"; shift
    mkdir -p "$(dirname "$outfile")"
    "$@" > "$outfile" 2>&1 || true
}

copy_log() {
    # copy_log <source> <dest_subdir>
    local src="$1" dest="${OUTDIR}/$2"
    mkdir -p "$dest"
    if [[ -f "$src" ]]; then
        cp -p "$src" "$dest/" 2>/dev/null || warn "Could not copy $src"
    elif [[ -d "$src" ]]; then
        cp -rp "$src" "$dest/" 2>/dev/null || warn "Could not copy $src"
    else
        warn "Not found: $src"
    fi
}

# =============================================================================
# 1. SYSTEM INFORMATION
# =============================================================================
section "System Information"
mkdir -p "${OUTDIR}/system_info"

run "${OUTDIR}/system_info/hostname.txt"          hostname -f
run "${OUTDIR}/system_info/uname.txt"             uname -a
run "${OUTDIR}/system_info/os_release.txt"        cat /etc/os-release
run "${OUTDIR}/system_info/lsb_release.txt"       lsb_release -a
run "${OUTDIR}/system_info/uptime.txt"            uptime
run "${OUTDIR}/system_info/date.txt"              date
run "${OUTDIR}/system_info/hardware_info.txt"     dmidecode 2>/dev/null || lshw -short 2>/dev/null || echo "dmidecode/lshw not available"
run "${OUTDIR}/system_info/cpu_info.txt"          lscpu
run "${OUTDIR}/system_info/memory_info.txt"       free -h
run "${OUTDIR}/system_info/disk_info.txt"         df -h
run "${OUTDIR}/system_info/block_devices.txt"     lsblk -o NAME,SIZE,TYPE,MOUNTPOINT
run "${OUTDIR}/system_info/pci_devices.txt"       lspci 2>/dev/null || echo "lspci not available"
run "${OUTDIR}/system_info/usb_devices.txt"       lsusb 2>/dev/null || echo "lsusb not available"
run "${OUTDIR}/system_info/kernel_modules.txt"    lsmod
run "${OUTDIR}/system_info/kernel_params.txt"     sysctl -a
run "${OUTDIR}/system_info/timezone.txt"          timedatectl 2>/dev/null || date +%Z
run "${OUTDIR}/system_info/locale.txt"            locale

# =============================================================================
# 2. USER ACCOUNTS & SESSIONS
# =============================================================================
section "User Accounts & Sessions"
mkdir -p "${OUTDIR}/users"

run "${OUTDIR}/users/passwd.txt"          cat /etc/passwd
run "${OUTDIR}/users/shadow_hashes.txt"   cat /etc/shadow
run "${OUTDIR}/users/group.txt"           cat /etc/group
run "${OUTDIR}/users/sudoers.txt"         cat /etc/sudoers
run "${OUTDIR}/users/sudoers_d.txt"       ls -la /etc/sudoers.d/ && cat /etc/sudoers.d/* 2>/dev/null
run "${OUTDIR}/users/who.txt"             who
run "${OUTDIR}/users/w.txt"               w
run "${OUTDIR}/users/last_logins.txt"     last -F -n 500
run "${OUTDIR}/users/lastb_failures.txt"  lastb -F -n 500
run "${OUTDIR}/users/lastlog.txt"         lastlog
run "${OUTDIR}/users/id_all_users.txt"    for u in $(cut -d: -f1 /etc/passwd); do id "$u" 2>/dev/null; done
run "${OUTDIR}/users/home_dirs.txt"       ls -la /home/

# Per-user shell history & recent files
for USER_HOME in /root /home/*; do
    [[ -d "$USER_HOME" ]] || continue
    UNAME=$(basename "$USER_HOME")
    mkdir -p "${OUTDIR}/users/${UNAME}"
    for HIST in .bash_history .zsh_history .sh_history .fish_history; do
        [[ -f "${USER_HOME}/${HIST}" ]] && cp -p "${USER_HOME}/${HIST}" "${OUTDIR}/users/${UNAME}/${HIST}" 2>/dev/null || true
    done
    run "${OUTDIR}/users/${UNAME}/recent_files.txt" find "${USER_HOME}" -maxdepth 3 -newer /proc/1 -type f 2>/dev/null | head -200
done

# =============================================================================
# 3. PROCESSES & SERVICES
# =============================================================================
section "Processes & Services"
mkdir -p "${OUTDIR}/processes"

run "${OUTDIR}/processes/ps_full.txt"             ps auxwwwef
run "${OUTDIR}/processes/ps_tree.txt"             pstree -p 2>/dev/null || ps f -e -o pid,ppid,cmd
run "${OUTDIR}/processes/top_snapshot.txt"        top -b -n1
run "${OUTDIR}/processes/open_files.txt"          lsof 2>/dev/null | head -2000
run "${OUTDIR}/processes/open_files_network.txt"  lsof -i -n -P 2>/dev/null
run "${OUTDIR}/processes/deleted_open_files.txt"  lsof +L1 2>/dev/null          # files deleted but still open (malware indicator)
run "${OUTDIR}/processes/proc_maps.txt"           for p in /proc/[0-9]*/maps; do echo "=== $p ==="; cat "$p" 2>/dev/null; done
run "${OUTDIR}/processes/proc_cmdlines.txt"       for p in /proc/[0-9]*/cmdline; do printf '%s: ' "$p"; cat "$p" 2>/dev/null | tr '\0' ' '; echo; done
run "${OUTDIR}/processes/proc_environ_root.txt"   cat /proc/1/environ 2>/dev/null | tr '\0' '\n'
run "${OUTDIR}/processes/systemd_units.txt"       systemctl list-units --type=service --all 2>/dev/null
run "${OUTDIR}/processes/systemd_failed.txt"      systemctl --failed 2>/dev/null
run "${OUTDIR}/processes/service_status.txt"      service --status-all 2>/dev/null

# =============================================================================
# 4. NETWORK STATE
# =============================================================================
section "Network State"
mkdir -p "${OUTDIR}/network"

run "${OUTDIR}/network/interfaces.txt"            ip a
run "${OUTDIR}/network/routes.txt"                ip route show table all
run "${OUTDIR}/network/arp_cache.txt"             ip neigh
run "${OUTDIR}/network/connections.txt"           ss -tulpan
run "${OUTDIR}/network/connections_netstat.txt"   netstat -tulpan 2>/dev/null || true
run "${OUTDIR}/network/listening_ports.txt"       ss -tlnp
run "${OUTDIR}/network/firewall_iptables.txt"     iptables -L -v -n --line-numbers 2>/dev/null
run "${OUTDIR}/network/firewall_ip6tables.txt"    ip6tables -L -v -n --line-numbers 2>/dev/null
run "${OUTDIR}/network/firewall_nftables.txt"     nft list ruleset 2>/dev/null
run "${OUTDIR}/network/firewall_ufw.txt"          ufw status verbose 2>/dev/null
run "${OUTDIR}/network/dns_resolv.txt"            cat /etc/resolv.conf
run "${OUTDIR}/network/dns_hosts.txt"             cat /etc/hosts
run "${OUTDIR}/network/hostname_conf.txt"         cat /etc/hostname
run "${OUTDIR}/network/wifi_networks.txt"         nmcli dev wifi list 2>/dev/null || iwlist scan 2>/dev/null
run "${OUTDIR}/network/network_manager_conns.txt" nmcli connection show 2>/dev/null
run "${OUTDIR}/network/nss_switch.txt"            cat /etc/nsswitch.conf
run "${OUTDIR}/network/proxy_env.txt"             env | grep -i proxy || echo "No proxy vars set"

# =============================================================================
# 5. PERSISTENCE MECHANISMS
# =============================================================================
section "Persistence Mechanisms"
mkdir -p "${OUTDIR}/persistence"

# Cron
run "${OUTDIR}/persistence/cron_system.txt"     crontab -l 2>/dev/null; for f in /etc/cron* /var/spool/cron*; do echo "=== $f ==="; ls -la "$f" 2>/dev/null; cat "$f" 2>/dev/null; done
run "${OUTDIR}/persistence/cron_all_users.txt"  for u in $(cut -d: -f1 /etc/passwd); do echo "=== $u ==="; crontab -l -u "$u" 2>/dev/null; done

# Systemd
run "${OUTDIR}/persistence/systemd_user_units.txt"    find /etc/systemd /lib/systemd /usr/lib/systemd /home -name '*.service' -o -name '*.timer' 2>/dev/null | xargs ls -la 2>/dev/null
mkdir -p "${OUTDIR}/persistence/systemd_units"
find /etc/systemd /lib/systemd /usr/lib/systemd -name '*.service' 2>/dev/null | while read -r f; do
    cp -p "$f" "${OUTDIR}/persistence/systemd_units/$(basename "$f").txt" 2>/dev/null || true
done

# Init.d / rc
run "${OUTDIR}/persistence/init_d.txt"          ls -la /etc/init.d/ 2>/dev/null
run "${OUTDIR}/persistence/rc_local.txt"         cat /etc/rc.local 2>/dev/null; cat /etc/rc.d/rc.local 2>/dev/null
run "${OUTDIR}/persistence/inittab.txt"          cat /etc/inittab 2>/dev/null

# AT jobs
run "${OUTDIR}/persistence/at_jobs.txt"          atq 2>/dev/null; ls -la /var/spool/at/ 2>/dev/null

# XDG autostart
run "${OUTDIR}/persistence/xdg_autostart.txt"    find /etc/xdg/autostart /home -name '*.desktop' 2>/dev/null | xargs ls -la 2>/dev/null

# SUID/SGID binaries (malware often drops these)
run "${OUTDIR}/persistence/suid_binaries.txt"    find / -perm -4000 -type f 2>/dev/null
run "${OUTDIR}/persistence/sgid_binaries.txt"    find / -perm -2000 -type f 2>/dev/null

# World-writable directories
run "${OUTDIR}/persistence/world_writable_dirs.txt" find / -xdev -type d -perm -0002 2>/dev/null

# Immutable files
run "${OUTDIR}/persistence/immutable_files.txt"  lsattr -R / 2>/dev/null | grep "\-i-" || true

# =============================================================================
# 6. SYSTEM LOGS
# =============================================================================
section "System Logs"
mkdir -p "${OUTDIR}/logs"

# journald
run "${OUTDIR}/logs/journal_all.txt"        journalctl -n 50000 --no-pager 2>/dev/null
run "${OUTDIR}/logs/journal_kernel.txt"     journalctl -k -n 5000 --no-pager 2>/dev/null
run "${OUTDIR}/logs/journal_auth.txt"       journalctl -u ssh -u sshd -u sudo --no-pager -n 5000 2>/dev/null
run "${OUTDIR}/logs/journal_boots.txt"      journalctl --list-boots --no-pager 2>/dev/null
run "${OUTDIR}/logs/dmesg.txt"              dmesg --time-format iso 2>/dev/null || dmesg

# Classic syslog files
for LOG in /var/log/syslog /var/log/messages /var/log/kern.log /var/log/auth.log \
           /var/log/secure /var/log/audit/audit.log /var/log/faillog \
           /var/log/wtmp /var/log/btmp /var/log/lastlog \
           /var/log/cron /var/log/dpkg.log /var/log/yum.log /var/log/dnf.log \
           /var/log/boot.log /var/log/daemon.log /var/log/user.log; do
    copy_log "$LOG" "logs"
done

# Rotate / archived logs
run "${OUTDIR}/logs/log_dir_listing.txt"    ls -laR /var/log/

# AppArmor / SELinux
run "${OUTDIR}/logs/apparmor_status.txt"    apparmor_status 2>/dev/null
run "${OUTDIR}/logs/selinux_status.txt"     sestatus 2>/dev/null
run "${OUTDIR}/logs/selinux_audit.txt"      ausearch -m avc 2>/dev/null | tail -500

# =============================================================================
# 7. INSTALLED PACKAGES & BINARIES
# =============================================================================
section "Installed Packages"
mkdir -p "${OUTDIR}/software"

run "${OUTDIR}/software/dpkg_packages.txt"    dpkg -l 2>/dev/null
run "${OUTDIR}/software/apt_history.txt"      cat /var/log/apt/history.log 2>/dev/null
run "${OUTDIR}/software/rpm_packages.txt"     rpm -qa --last 2>/dev/null
run "${OUTDIR}/software/pip_packages.txt"     pip list 2>/dev/null; pip3 list 2>/dev/null
run "${OUTDIR}/software/gem_packages.txt"     gem list 2>/dev/null
run "${OUTDIR}/software/npm_global.txt"       npm list -g --depth=0 2>/dev/null
run "${OUTDIR}/software/snap_packages.txt"    snap list 2>/dev/null
run "${OUTDIR}/software/flatpak_packages.txt" flatpak list 2>/dev/null

# Recently modified binaries in PATH (possible malware drops)
run "${OUTDIR}/software/recently_modified_binaries.txt" \
    find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
         -newer /proc/1 -type f 2>/dev/null

# Hashes of key system binaries
run "${OUTDIR}/software/critical_binary_hashes.txt" \
    sha256sum /bin/sh /bin/bash /bin/ls /bin/ps /bin/netstat /bin/ss \
              /sbin/init /usr/bin/sudo /usr/bin/ssh 2>/dev/null

# =============================================================================
# 8. FILE SYSTEM ARTIFACTS
# =============================================================================
section "File System Artifacts"
mkdir -p "${OUTDIR}/filesystem"

run "${OUTDIR}/filesystem/find_tmp.txt"           find /tmp /var/tmp -ls 2>/dev/null
run "${OUTDIR}/filesystem/hidden_files_root.txt"  find / -maxdepth 4 -name '.*' -type f 2>/dev/null | head -500
run "${OUTDIR}/filesystem/large_files.txt"        find / -xdev -size +50M -type f 2>/dev/null | head -200
run "${OUTDIR}/filesystem/recently_modified.txt"  find / -xdev -newer /proc/1 -type f 2>/dev/null | grep -v '/proc\|/sys\|/dev' | head -1000
run "${OUTDIR}/filesystem/setuid_world_writable.txt" find / -xdev \( -perm -4002 -o -perm -2002 \) -type f 2>/dev/null
run "${OUTDIR}/filesystem/dev_directory.txt"      ls -la /dev/

# Mounts
run "${OUTDIR}/filesystem/mounts.txt"             mount
run "${OUTDIR}/filesystem/fstab.txt"              cat /etc/fstab

# =============================================================================
# 9. NETWORK CONFIGURATION & DNS CACHE
# =============================================================================
section "Network Config Files"
mkdir -p "${OUTDIR}/network_config"

for CONF in /etc/network/interfaces /etc/NetworkManager/NetworkManager.conf \
            /etc/wpa_supplicant/wpa_supplicant.conf /etc/sysconfig/network-scripts; do
    copy_log "$CONF" "network_config"
done

run "${OUTDIR}/network_config/systemd_resolved.txt"  cat /etc/systemd/resolved.conf 2>/dev/null
run "${OUTDIR}/network_config/dns_cache.txt"          systemd-resolve --statistics 2>/dev/null
run "${OUTDIR}/network_config/iptables_save.txt"      iptables-save 2>/dev/null

# =============================================================================
# 10. BROWSER ARTIFACTS
# =============================================================================
section "Browser Artifacts"
mkdir -p "${OUTDIR}/browsers"

BROWSER_DIRS=(
    ".config/google-chrome"
    ".config/chromium"
    ".mozilla/firefox"
    ".config/BraveSoftware"
    ".config/microsoft-edge"
    ".opera"
)

for USER_HOME in /root /home/*; do
    [[ -d "$USER_HOME" ]] || continue
    UNAME=$(basename "$USER_HOME")
    for BDIR in "${BROWSER_DIRS[@]}"; do
        FULL="${USER_HOME}/${BDIR}"
        [[ -d "$FULL" ]] || continue
        BROWSER_NAME=$(basename "$BDIR")
        DEST="${OUTDIR}/browsers/${UNAME}/${BROWSER_NAME}"
        mkdir -p "$DEST"
        # Extensions
        find "$FULL" -name 'manifest.json' -path '*/Extensions/*' 2>/dev/null | head -50 | while read -r mf; do
            cp -p "$mf" "${DEST}/ext_$(echo "$mf" | tr '/' '_').json" 2>/dev/null || true
        done
        # History & cookies (metadata only — no content)
        for ARTIFACT in History Cookies "Top Sites" "Login Data" Bookmarks preferences; do
            find "$FULL" -name "$ARTIFACT" -not -name '*.journal' 2>/dev/null | head -5 | while read -r af; do
                cp -p "$af" "${DEST}/$(basename "$af")_$(date +%s)" 2>/dev/null || true
            done
        done
    done
done

# =============================================================================
# 11. DOWNLOADS & SUSPICIOUS LOCATIONS
# =============================================================================
section "Downloads & Suspicious Locations"
mkdir -p "${OUTDIR}/downloads"

for USER_HOME in /root /home/*; do
    [[ -d "$USER_HOME" ]] || continue
    UNAME=$(basename "$USER_HOME")
    run "${OUTDIR}/downloads/${UNAME}_downloads.txt" \
        find "${USER_HOME}/Downloads" -ls 2>/dev/null || true
done

run "${OUTDIR}/downloads/tmp_listing.txt" find /tmp /var/tmp -ls 2>/dev/null
run "${OUTDIR}/downloads/run_directory.txt" ls -la /run/ 2>/dev/null

# =============================================================================
# 12. MALWARE INDICATORS — QUICK CHECKS
# =============================================================================
section "Malware Indicator Checks"
mkdir -p "${OUTDIR}/malware_indicators"

# Known suspicious locations where malware drops payloads
run "${OUTDIR}/malware_indicators/suspicious_locations.txt" \
    find /tmp /var/tmp /dev/shm /run/shm /proc/*/fd -maxdepth 1 \
         -type f -executable 2>/dev/null

# Processes with deleted executable on disk (common rootkit/malware sign)
run "${OUTDIR}/malware_indicators/deleted_exe_running.txt" \
    ls -la /proc/*/exe 2>/dev/null | grep '(deleted)' || echo "None found"

# LD_PRELOAD hijacks
run "${OUTDIR}/malware_indicators/ld_preload.txt" \
    cat /etc/ld.so.preload 2>/dev/null; \
    env | grep LD_PRELOAD || echo "No LD_PRELOAD"

# Unusual listening services
run "${OUTDIR}/malware_indicators/unusual_listeners.txt" \
    ss -tlnp | grep -v '127.0.0.1\|::1' | grep -v 'sshd\|httpd\|nginx\|systemd'

# Kernel rootkit check
run "${OUTDIR}/malware_indicators/kernel_symbols.txt" \
    cat /proc/kallsyms 2>/dev/null | grep -i 'hook\|hide\|rootkit' || echo "No obvious rootkit symbols"

# Check for common webshells
run "${OUTDIR}/malware_indicators/webshell_search.txt" \
    find /var/www /srv/www /usr/share/nginx /usr/share/apache2 \
         -name '*.php' -o -name '*.jsp' -o -name '*.aspx' 2>/dev/null | \
    xargs grep -l 'eval\|base64_decode\|system\|exec\|passthru' 2>/dev/null | head -50

# =============================================================================
# 13. SSH & KEYS
# =============================================================================
section "SSH & Cryptographic Keys"
mkdir -p "${OUTDIR}/ssh"

copy_log "/etc/ssh/sshd_config" "ssh"
run "${OUTDIR}/ssh/authorized_keys_all.txt" \
    find /root /home -name 'authorized_keys' 2>/dev/null | xargs cat 2>/dev/null

run "${OUTDIR}/ssh/known_hosts_all.txt" \
    find /root /home -name 'known_hosts' 2>/dev/null | xargs cat 2>/dev/null

# =============================================================================
# 14. ENVIRONMENT & VARIABLES
# =============================================================================
section "Environment"
mkdir -p "${OUTDIR}/environment"

run "${OUTDIR}/environment/env_vars.txt"          env | sort
run "${OUTDIR}/environment/path.txt"              echo "$PATH"
run "${OUTDIR}/environment/profile_d.txt"         ls -la /etc/profile.d/ && cat /etc/profile.d/*.sh 2>/dev/null
run "${OUTDIR}/environment/bashrc_global.txt"     cat /etc/bash.bashrc 2>/dev/null
run "${OUTDIR}/environment/profile_global.txt"    cat /etc/profile 2>/dev/null
run "${OUTDIR}/environment/environment_file.txt"  cat /etc/environment 2>/dev/null

# =============================================================================
# 15. ARCHIVE & CLEAN UP
# =============================================================================
section "Packaging Archive"

ARCHIVE="${DESKTOP}/${COLLECTION_NAME}.zip"
zip -r "$ARCHIVE" "$OUTDIR" -x '*.journal' > /dev/null 2>&1
rm -rf "$WORKDIR"

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║   COLLECTION COMPLETE                                        ║${NC}"
echo -e "${GREEN}║   Archive: ${ARCHIVE}${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo "SHA-256 of archive:"
sha256sum "$ARCHIVE"
