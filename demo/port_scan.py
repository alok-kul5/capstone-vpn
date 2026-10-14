"""demo/port_scan.py - non-blocking TCP connect scan of ports 1-4000 on 10.8.0.1."""
import socket, time

TARGET, LAST_PORT, BATCH = "10.8.0.1", 4000, 200   # our own Pi only
start, pending = time.time(), []
for port in range(1, LAST_PORT + 1):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setblocking(False)
    s.connect_ex((TARGET, port))                    # sends a SYN, does not wait
    pending.append(s)
    if len(pending) >= BATCH:
        time.sleep(0.1)                             # let SYN-ACK / RST replies arrive
        for p in pending:
            p.close()
        pending.clear()
for p in pending:
    p.close()
print(f"probed {LAST_PORT} ports in {time.time() - start:.1f} s")
