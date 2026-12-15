# Detailed Project Documentation

**Project:** Network Request Rate Detector (DoS Detection & Auto-Block)  
**Author:** Asad Javed | Registration No: CSEC231102065 | BS Cyber Security | 7th Semester | Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan

## 1. Problem Statement

A server can handle only a limited number of requests per second. If one source sends an abnormally high number of requests (a Denial-of-Service style attack), legitimate users are denied service. The goal is to **analyze network requests, detect unusually high request rates from a source, and generate an alert or block that source.**

## 2. Objectives

1. Observe incoming requests and identify their source IP.
2. Measure the request rate of each source.
3. Detect sources whose rate exceeds a threshold.
4. Raise an alert and block the source automatically.
5. Visualize everything live and test it with real devices.

## 3. System Architecture

```
 [Normal users]  ----\
 [Phone (visitor)] ---+--> HTTP requests --> [ Server + Detector (real_app.py) ] --> HTTP 200 or 429
 [client.py attacker]-/                              |
                                                     +--> /stats (JSON) --> [ Live Dashboard in browser ]
                                                     +--> alerts.log
```

Components:

| Component | Role |
|---|---|
| Server (`ThreadingHTTPServer`) | Accepts requests, handles many clients concurrently |
| Detector (`check()`) | Sliding-window rate counting per IP, alert and block logic |
| Dashboard (`/dashboard`) | Polls `/stats` every 0.5 s and draws counters, graph, tables |
| Visitor page (`/visit`) | Mobile page to send normal or flood traffic |
| `client.py` | Command-line traffic generator |
| `simulation/rate_detector.py` | Offline simulation of the same algorithm with fake traffic |

## 4. Detection Algorithm (Sliding Window)

For every source IP the server keeps a queue (`deque`) of request timestamps.

1. A request arrives at time `t` from IP `ip`.
2. If `ip` is currently blocked (`t < blocked_until[ip]`), reject with **HTTP 429**.
3. Otherwise append `t` to the queue of `ip`.
4. Remove timestamps older than `t - WINDOW`.
5. If `len(queue) > THRESHOLD`: set `blocked_until[ip] = t + BLOCK_TIME`, record an **alert**, reject with 429.
6. Else accept the request (HTTP 200).

Complexity: each request is processed in amortized O(1) time. A lock protects the shared data because requests are handled by multiple threads.

**Parameters:** `WINDOW = 5 s`, `THRESHOLD = 30`, `BLOCK_TIME = 20 s` (adjustable live).

**Trade-off:** a low threshold may block legitimate users (false positives); a high threshold may miss attackers (false negatives).

## 5. Features and Functionality

| Feature | Description |
|---|---|
| Real source identification | Uses the socket address of every connection |
| Rate limiting | Sliding window per IP |
| Alerts | Dashboard panel with sound, console line, `alerts.log` entry |
| Auto-block / auto-unblock | Block for `BLOCK_TIME`, then allow again |
| Live counters | Total, allowed, blocked, alerts |
| Live graph | Requests per second (allowed vs blocked), last 60 s |
| Top sources table | Requests in current window, load bar, status |
| Live request feed | Every request: time, IP, device type, server reply |
| Live settings | Sliders for threshold, window and block time |
| Mobile attack page | Normal mode and 5-second flood; screen turns red when blocked |
| Simulation | Reproducible fake traffic (seeded) with CSV log |

## 6. HTTP Endpoints

| Endpoint | Description |
|---|---|
| `/` | The protected resource; rate limited (200 or 429) |
| `/dashboard` | Live dashboard page |
| `/visit` | Mobile visitor / attacker page |
| `/stats` | JSON: counters, settings, top sources, alerts, feed, 60 s series |
| `/config?threshold=..&window=..&block=..` | Change settings |
| `/reset` | Reset all counters and blocks |
| `/whoami` | Returns the caller's IP address |

Note: the `X-Test-IP` header lets one machine pretend to be several sources for the browser demo button. It is for demonstration only and must never be trusted in production.

## 7. Testing

| Test | Procedure | Expected result |
|---|---|---|
| Normal user | `python client.py normal` | All requests HTTP 200, no alert |
| Single attacker | `python client.py attack` | Alert after more than 30 requests in 5 s, then HTTP 429 |
| Mobile attack | Phone `/visit` -> FLOOD | Phone's real IP blocked, dashboard alert, phone screen red |
| Auto-unblock | Wait 20 s after block | Requests accepted again |
| Threshold change | Lower threshold with slider | Normal users also get blocked (false positives) |
| Simulation | `python simulation/rate_detector.py` | Alerts for attacker IPs only |

Observed results: in testing, an IP sending 50-60 requests rapidly was allowed exactly 30 requests, triggered 1 alert, and the remaining requests were rejected with HTTP 429. Normal clients (about 1 request per second) were never blocked.

## 8. Technologies Used

Python 3 (standard library: `http.server`, `threading`, `collections.deque`, `socket`, `json`), HTML, CSS, JavaScript (Canvas), HTTP/1.1.

## 9. Limitations

- Per-IP detection only; a distributed attack from many IPs is not aggregated.
- Application-level blocking, not firewall-level.
- State is kept in memory and lost on restart.
- Clients behind one shared IP (NAT) are treated as a single source.

## 10. Future Work

- Adaptive threshold from normal traffic statistics (mean + 3 sigma)
- Aggregate detection for DDoS
- Firewall integration (e.g., `iptables` / `netsh`) in an isolated VM
- Persistent storage and email/SMS alerts
- Authentication for the dashboard

## 11. Conclusion

The project demonstrates a working rate-based DoS detection and mitigation system: it identifies request sources, measures their rate with a sliding window, raises alerts, blocks abusive sources automatically, and visualizes the process live, including attacks launched from real mobile devices.

## 12. Author

**Asad Javed** | Registration No: CSEC231102065 | BS Cyber Security | 7th Semester | Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan  
GitHub: https://github.com/YOUR-USERNAME | LinkedIn: YOUR LINKEDIN URL

*Signed: ______ Asad Javed ______*
