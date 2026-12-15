"""
Author: Asad Javed  |  Registration No: CSEC231102065  |  Course: BS Cyber Security  |  Semester: 7th Semester  |  Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan
Test client for YOUR OWN server only.
  python client.py normal            -> well-behaved user (1 request/sec)
  python client.py attack            -> burst of requests for 10 seconds
Optional: 2nd argument = fake source IP, or "real" to use your real IP.
  python client.py attack 10.0.0.5
"""
import random
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter

URL = "http://127.0.0.1:8080/"   # change to the server laptop's IP for multi-device test
mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
default_ip = "192.168.1.10" if mode == "normal" else "10.0.0.1"
ip = sys.argv[2] if len(sys.argv) > 2 else default_ip
results = Counter()


def hit():
    headers = {} if ip == "real" else {"X-Test-IP": ip}
    try:
        code = urllib.request.urlopen(urllib.request.Request(URL, headers=headers), timeout=3).status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        code = "error"
    results[code] += 1


def attacker(end):
    while time.time() < end:
        hit()


if mode == "attack":
    end = time.time() + 10
    threads = [threading.Thread(target=attacker, args=(end,)) for _ in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
else:
    end = time.time() + 20
    while time.time() < end:
        hit()
        time.sleep(random.uniform(0.5, 1.5))

print(f"{mode} from {ip}: 200 OK = {results[200]}, 429 BLOCKED = {results[429]}, other = {sum(results.values()) - results[200] - results[429]}")
