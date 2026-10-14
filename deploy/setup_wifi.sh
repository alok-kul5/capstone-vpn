#!/bin/bash
# setup_wifi.sh - put the Pi on Wi-Fi so the VPN works without the Ethernet cable.
#
# The VPN server listens on 0.0.0.0:5555 and its NAT follows whatever uplink is
# active, so all the Pi needs is a Wi-Fi connection that clients can reach.
#
#   sudo bash setup_wifi.sh add "<SSID>" [priority]   join a network (asks for the password)
#                                                    higher priority wins when several are in range
#   sudo bash setup_wifi.sh fallback-ap              Pi hosts its own Wi-Fi "CapstoneVPN-Pi"
#                                                    when no known network shows up at boot
#   sudo bash setup_wifi.sh remove "<profile name>"  forget a saved network
#   bash setup_wifi.sh status                        what wlan0 is doing (no sudo needed)
#
# Hardware limit: the Pi 3's Wi-Fi (BCM43438) is 2.4 GHz only. A 5 GHz network
# (or a phone hotspot set to 5 GHz) is invisible to it.
set -euo pipefail

AP_NAME="capstone-ap"
AP_SSID="CapstoneVPN-Pi"
AP_ADDR="10.42.0.1/24"
DIR="$(cd "$(dirname "$0")/.." && pwd)"

need_root() { [ "$(id -u)" -eq 0 ] || { echo "run with sudo: sudo bash $0 $*" >&2; exit 1; }; }

ask_password() {        # $1 = prompt; WPA2 needs 8..63 characters
    local pw
    while :; do
        read -r -s -p "$1: " pw; echo >&2
        [ ${#pw} -ge 8 ] && [ ${#pw} -le 63 ] && break
        echo "WPA2 passwords are 8-63 characters, try again" >&2
    done
    printf '%s' "$pw"
}

wifi_state() { nmcli -t -f DEVICE,STATE dev | awk -F: '$1=="wlan0"{print $2}'; }

cmd_status() {
    echo "wlan0: $(wifi_state)"
    ip -4 -br addr show wlan0 || true
    echo; echo "saved Wi-Fi profiles (higher priority is tried first):"
    nmcli -t -f NAME,TYPE con show | awk -F: '$2=="802-11-wireless"{print $1}' | while read -r n; do
        printf '  %-28s ssid=%-24s priority=%-4s autoconnect=%s\n' "$n" \
            "$(nmcli -g 802-11-wireless.ssid con show "$n")" \
            "$(nmcli -g connection.autoconnect-priority con show "$n")" \
            "$(nmcli -g connection.autoconnect con show "$n")"
    done
    echo; echo "in range now (2.4 GHz only):"
    nmcli -f SSID,CHAN,SIGNAL,SECURITY dev wifi list 2>/dev/null | head -12
    echo; echo "clients dial: alok.local (or the wlan0 address above) port 5555/udp"
}

cmd_add() {
    need_root "$@"
    local ssid="${1:?usage: setup_wifi.sh add \"<SSID>\" [priority]}" prio="${2:-10}"
    local name="wifi-$ssid" pw
    pw="$(ask_password "Wi-Fi password for '$ssid'")"
    nmcli con delete "$name" >/dev/null 2>&1 || true
    # powersave 2 = off: brcmfmac power saving adds 100+ ms latency spikes and
    # drops bursts of UDP, which the tunnel feels as stalls.
    nmcli con add type wifi ifname wlan0 con-name "$name" ssid "$ssid" \
        802-11-wireless.band bg 802-11-wireless.powersave 2 \
        wifi-sec.key-mgmt wpa-psk wifi-sec.psk "$pw" \
        connection.autoconnect yes connection.autoconnect-priority "$prio" >/dev/null
    echo "saved '$ssid' as profile $name (priority $prio)"
    if nmcli -w 30 con up "$name" >/dev/null 2>&1; then
        echo "connected: $(ip -4 -br addr show wlan0 | awk '{print $3}')"
    else
        echo "not in range right now; the Pi joins it automatically when it appears"
    fi
}

cmd_remove() {
    need_root "$@"
    nmcli con delete "${1:?usage: setup_wifi.sh remove \"<profile name>\"}"
}

cmd_fallback_ap() {
    need_root "$@"
    local pw
    pw="$(ask_password "Password for the Pi's own Wi-Fi '$AP_SSID'")"
    nmcli con delete "$AP_NAME" >/dev/null 2>&1 || true
    # shared = NetworkManager runs DHCP (dnsmasq) for joining devices; the Pi is
    # 10.42.0.1. proto rsn + ccmp: brcmfmac's AP mode fails with WPA1/TKIP.
    # autoconnect no: only the boot check below starts it.
    nmcli con add type wifi ifname wlan0 con-name "$AP_NAME" ssid "$AP_SSID" \
        802-11-wireless.mode ap 802-11-wireless.band bg 802-11-wireless.channel 6 \
        802-11-wireless.powersave 2 \
        ipv4.method shared ipv4.addresses "$AP_ADDR" ipv6.method disabled \
        wifi-sec.key-mgmt wpa-psk wifi-sec.proto rsn wifi-sec.pairwise ccmp \
        wifi-sec.group ccmp wifi-sec.psk "$pw" connection.autoconnect no >/dev/null
    cat > /etc/systemd/system/capstone-wifi-fallback.service <<EOF
# Starts the Pi's own Wi-Fi ($AP_SSID) if no known network is joined 60 s after boot.
[Unit]
Description=CapstoneVPN Wi-Fi fallback access point
After=NetworkManager.service
Wants=NetworkManager.service

[Service]
Type=oneshot
ExecStart=/bin/bash $DIR/deploy/setup_wifi.sh boot-check

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable capstone-wifi-fallback.service >/dev/null
    echo "fallback AP ready: if no saved network is in range at boot, the Pi hosts"
    echo "'$AP_SSID' (WPA2). Join it from the laptop; the server is 10.42.0.1 / alok.local."
    echo "Start it now by hand:  sudo nmcli con up $AP_NAME"
}

cmd_boot_check() {          # run by capstone-wifi-fallback.service
    for _ in $(seq 60); do
        [ "$(wifi_state)" = "connected" ] && { echo "wlan0 joined a network; no AP needed"; exit 0; }
        sleep 1
    done
    echo "no known Wi-Fi after 60 s: starting $AP_SSID"
    nmcli con up "$AP_NAME"
}

case "${1:-status}" in
    add)          shift; cmd_add "$@" ;;
    remove)       shift; cmd_remove "$@" ;;
    fallback-ap)  shift; cmd_fallback_ap "$@" ;;
    boot-check)   cmd_boot_check ;;
    status)       cmd_status ;;
    *)            sed -n '2,15p' "$0"; exit 1 ;;
esac
