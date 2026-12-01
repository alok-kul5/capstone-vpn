import os, subprocess
from .models import log_event 

BACKEND = os.environ.get("FIREWALL_BACKEND", "stub")   # "stub" on your laptop, "iptables" on the Pi later

def block_ip(ip_address):
    if BACKEND == "iptables":
        subprocess.run(["iptables", "-I", "FORWARD", "-s", ip_address, "-j", "DROP"], check=False)
    else:
        # stub backend: no real network to block on a laptop — just record the decision
        print(f"[STUB] Would block {ip_address} (set FIREWALL_BACKEND=iptables on the Pi to enforce for real)")
    log_event("IP_BLOCKED", ip_address)

def unblock_ip(ip_address):
    if BACKEND == "iptables":
        subprocess.run(["iptables", "-D", "FORWARD", "-s", ip_address, "-j", "DROP"], check=False)
    else:
        print(f"[STUB] Would unblock {ip_address}")
    log_event("IP_UNBLOCKED", ip_address)