"""demo/udp_flood.py - ~3000 pps of zero-filled UDP to random ports on 10.8.0.1 for 8 s."""
import random, socket, time

TARGET, SECONDS, RATE = "10.8.0.1", 8, 3000      # our own Pi only
payload = bytes(512)                              # zero-filled, like many flood tools
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sent, start = 0, time.time()
while time.time() - start < SECONDS:
    try:
        s.sendto(payload, (TARGET, random.randint(1024, 65535)))
        sent += 1
    except OSError:                               # e.g. ICMP unreachable surfaced by Windows
        pass
    if sent % 30 == 0:                            # pace to RATE
        time.sleep(max(0.0, start + sent / RATE - time.time()))
print(f"sent {sent} datagrams in {time.time() - start:.1f} s")
