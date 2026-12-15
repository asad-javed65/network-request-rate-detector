"""
Author: Asad Javed  |  Registration No: CSEC231102065  |  Course: BS Cyber Security  |  Semester: 7th Semester  |  Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan
Simulated network traffic: detect high request rates per source IP,
then raise an alert and block the source for a while.
Uses only the Python standard library. Run:  python rate_detector.py
"""
import csv
import random
from collections import deque, defaultdict

# ---------------- Settings (tune these for your experiments) ----------------
DURATION = 60          # simulated seconds
NORMAL_USERS = 20      # well-behaved sources
ATTACKERS = 2          # sources that will send bursts
WINDOW = 5             # sliding window size (seconds)
THRESHOLD = 30         # max requests allowed per source inside WINDOW
BLOCK_TIME = 20        # seconds a source stays blocked
SEED = 42              # same seed = same traffic every run


# ---------------- 1. Traffic simulator ----------------
def generate_traffic():
    random.seed(SEED)
    events = []  # (timestamp, source_ip)

    # Normal users: random, low request rate (Poisson-style gaps)
    for i in range(NORMAL_USERS):
        ip = f"192.168.1.{i + 10}"
        rate = random.uniform(0.2, 1.0)  # requests per second
        t = 0.0
        while True:
            t += random.expovariate(rate)
            if t > DURATION:
                break
            events.append((t, ip))

    # Attackers: normal-looking traffic plus a sudden high-rate burst
    for i in range(ATTACKERS):
        ip = f"10.0.0.{i + 1}"
        start = random.uniform(10, 35)
        burst_len = random.uniform(8, 15)
        t = start
        while t < start + burst_len:
            t += random.expovariate(25)  # ~25 requests per second
            events.append((t, ip))

    events.sort()
    return events


# ---------------- 2. Detector + blocker ----------------
class RateLimiter:
    def __init__(self, window, threshold, block_time):
        self.window = window
        self.threshold = threshold
        self.block_time = block_time
        self.history = defaultdict(deque)  # ip -> timestamps in window
        self.blocked_until = {}            # ip -> unblock time

    def process(self, ts, ip):
        # Already blocked?
        if ip in self.blocked_until:
            if ts < self.blocked_until[ip]:
                return "BLOCKED"
            del self.blocked_until[ip]     # block expired
            self.history[ip].clear()

        q = self.history[ip]
        q.append(ts)
        while q and q[0] < ts - self.window:  # drop old requests
            q.popleft()

        if len(q) > self.threshold:
            self.blocked_until[ip] = ts + self.block_time
            return "ALERT"
        return "ALLOWED"


# ---------------- 3. Run the analysis ----------------
def main():
    events = generate_traffic()
    limiter = RateLimiter(WINDOW, THRESHOLD, BLOCK_TIME)
    stats = defaultdict(lambda: {"allowed": 0, "blocked": 0})
    alerts = []

    with open("log.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["time", "source_ip", "decision"])
        for ts, ip in events:
            decision = limiter.process(ts, ip)
            w.writerow([round(ts, 3), ip, decision])
            if decision == "ALERT":
                alerts.append((ts, ip))
                print(f"[ALERT] t={ts:6.2f}s  {ip} exceeded {THRESHOLD} "
                      f"requests in {WINDOW}s -> BLOCKED for {BLOCK_TIME}s")
                stats[ip]["allowed"] += 1
            elif decision == "BLOCKED":
                stats[ip]["blocked"] += 1
            else:
                stats[ip]["allowed"] += 1

    print("\n--- Summary ---")
    print(f"Total requests: {len(events)}   Alerts: {len(alerts)}")
    for ip, s in sorted(stats.items()):
        if s["blocked"]:
            print(f"{ip}: allowed={s['allowed']}  blocked={s['blocked']}")
    print("Full log saved to log.csv")


if __name__ == "__main__":
    main()
