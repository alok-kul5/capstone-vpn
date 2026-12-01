#!/bin/sh
# One-time setup on the Pi: run the VPN server (and the dashboard) as systemd
# services, started automatically at boot. After this there is nothing to type
# before a demo: power on the Pi, then click Connect on the laptop.
#
#   sudo sh deploy/install_services.sh             # install + start now + start at boot
#   sudo sh deploy/install_services.sh uninstall   # remove all three services
#
# Day to day (no need for a terminal window that must stay open):
#   systemctl status capstone-vpn                  # is it running?
#   journalctl -u capstone-vpn -f                  # live log (Ctrl+C only stops the log view)
#   sudo systemctl restart capstone-vpn            # restart (e.g. after copying new code)
#   sudo systemctl stop capstone-vpn               # stop (tun0 / nft / ip_forward cleaned up)
set -eu

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo:  sudo sh deploy/install_services.sh"
    exit 1
fi

DIR=$(cd "$(dirname "$0")/.." && pwd)
RUN_USER=${SUDO_USER:-$(stat -c %U "$DIR")}
UNITS="capstone-vpn capstone-dashboard capstone-ml"

if [ "${1:-install}" = "uninstall" ]; then
    systemctl disable --now capstone-ml 2>/dev/null || true
    systemctl disable --now capstone-dashboard 2>/dev/null || true
    systemctl disable --now capstone-vpn 2>/dev/null || true
    rm -f /etc/systemd/system/capstone-vpn.service /etc/systemd/system/capstone-dashboard.service \n          /etc/systemd/system/capstone-ml.service
    systemctl daemon-reload
    echo "Removed. Start the server by hand again with:  cd $DIR && sudo python3 vpn_server.py"
    exit 0
fi

[ -f "$DIR/vpn_server.py" ] || { echo "vpn_server.py not found in $DIR"; exit 1; }
[ -f "$DIR/server.key" ]    || { echo "server.key not found in $DIR"; exit 1; }

# Two servers can't share UDP 5555 / tun0: refuse while a hand-started one runs.
if pgrep -f "python3? .*vpn_server\.py" >/dev/null 2>&1 && ! systemctl is-active --quiet capstone-vpn; then
    echo "A vpn_server.py started by hand is still running."
    echo "Stop it first (Ctrl+C in its window), then run this again."
    exit 1
fi

for unit in $UNITS; do
    sed -e "s#@DIR@#$DIR#g" -e "s#@USER@#$RUN_USER#g" "$DIR/deploy/$unit.service" \
        > "/etc/systemd/system/$unit.service"
done
systemctl daemon-reload
systemctl enable --now capstone-vpn

if [ -x "$DIR/.venv/bin/python" ]; then
    systemctl enable --now capstone-dashboard
else
    echo "Dashboard skipped: no venv. Create it with:  python3 -m venv $DIR/.venv && $DIR/.venv/bin/pip install flask==3.1.3"
fi

# ML worker: only when the venv can load scikit-learn and the trained model is here.
if [ -x "$DIR/.venv/bin/python" ] && "$DIR/.venv/bin/python" -c "import sklearn, pandas, joblib" 2>/dev/null         && [ -f "$DIR/ml/anomaly_model.pkl" ]; then
    systemctl enable --now capstone-ml
else
    systemctl disable --now capstone-ml 2>/dev/null || true
    echo "ML worker skipped: needs ml/anomaly_model.pkl and scikit-learn in $DIR/.venv"
    echo "  (pip install the versions in requirements-ml.txt, the ones the model was trained with)"
fi

sleep 3
echo
systemctl --no-pager --lines=6 status capstone-vpn || true
echo
for unit in $UNITS; do
    printf "%-20s %s (at boot: %s)\n" "$unit" "$(systemctl is-active "$unit" || true)" "$(systemctl is-enabled "$unit" 2>/dev/null || true)"
done
echo
echo "Done. The VPN server now starts by itself whenever the Pi boots."
echo "Dashboard: http://10.8.0.1:8080/ (from a connected VPN client)"
