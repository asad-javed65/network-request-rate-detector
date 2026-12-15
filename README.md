# Network Request Rate Detector (DoS Detection & Auto-Block)

A semester project that **monitors network requests, detects unusually high request rates from a single source, raises an alert, and automatically blocks that source**. It includes a real HTTP server, a live web dashboard, a mobile "attacker" page, and a traffic simulator.

> **Author:** Asad Javed  
> **Registration No:** CSEC231102065  
> **Course / Semester:** BS Cyber Security, 7th Semester  
> **University:** Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan  
> **GitHub:** https://github.com/YOUR-USERNAME  
> **LinkedIn:** YOUR LINKEDIN URL

---

## Features

- Real HTTP server that identifies the **source IP** of every request
- **Sliding-window rate limiting** per IP (default: more than 30 requests in 5 seconds)
- **Instant alert** (dashboard alert panel, sound, console message, `alerts.log` file)
- **Automatic blocking** for a configurable time; blocked clients receive **HTTP 429 Too Many Requests**
- **Live dashboard**: counters, requests-per-second graph, top sources, live request feed
- **Mobile attack demo**: open a link on a phone and flood the server; the phone's real IP gets blocked
- Live **settings sliders** (threshold, window, block time)
- Offline **traffic simulator** for experiments
- Pure Python standard library, **no external dependencies**

## Project Structure

```
network-request-rate-detector/
|-- real_app.py                  # Server + detector + live dashboard + mobile page (main project)
|-- client.py                    # Command-line traffic generator (normal / attack)
|-- simulation/
|   +-- rate_detector.py         # Offline simulation of the same algorithm
|-- docs/
|   +-- DOCUMENTATION.md         # Detailed documentation
|-- screenshots/                 # Project screenshots
|-- LICENSE
+-- README.md
```

## Requirements

- Python **3.8 or newer** (https://www.python.org/downloads/)
- A web browser (Chrome / Edge / Firefox)
- Optional: a phone or second laptop on the same WiFi/hotspot for the real attack demo

No `pip install` is needed.

## Installation & Setup

1. **Install Python** and tick **"Add Python to PATH"** during installation. Verify:
   ```
   python --version
   ```
2. **Get the project**
   ```
   git clone https://github.com/YOUR-USERNAME/network-request-rate-detector.git
   cd network-request-rate-detector
   ```
   (or click **Code -> Download ZIP** on GitHub, extract it, and open a terminal in that folder.)
3. **Run the server**
   ```
   python real_app.py
   ```
   The terminal prints the dashboard link and the phone link.
4. **Open the dashboard** on the same computer: <http://127.0.0.1:8080/dashboard>

## Usage

### A. Demo attack from the browser
On the dashboard click **Demo attack (from this browser)**. One IP sends a burst of requests; the graph rises, an alert appears, and the IP shows as **BLOCKED**.

### B. Real attack from a mobile phone
1. Connect the phone and the laptop to the **same WiFi / hotspot**.
2. Open the phone link shown in the terminal, e.g. `http://192.168.x.x:8080/visit`.
3. Tap **Behave normally** (never blocked), then **ATTACK: FLOOD**.
4. The dashboard shows the phone's real IP as blocked and the phone screen turns red.

### C. Attack from another computer
Edit `URL` in `client.py` to `http://<SERVER-IP>:8080/` and run:
```
python client.py attack real
python client.py normal real
```

### D. Offline simulation (no network needed)
```
python simulation/rate_detector.py
```
Prints alerts and a summary, and writes `log.csv`.

## Configuration

| Setting | Default | Meaning |
|---|---|---|
| Threshold | 30 | Max requests allowed per source inside the window |
| Window | 5 s | Length of the sliding window |
| Block time | 20 s | How long a source stays blocked |

Change them live with the dashboard sliders, or edit the `cfg` dictionary in `real_app.py`.

## Troubleshooting

| Problem | Fix |
|---|---|
| `python` not recognized | Reinstall Python with "Add to PATH" ticked, or try `py real_app.py` |
| "port 8080 is already used" | Close old server windows (Ctrl+C) and run again |
| Phone cannot open the link | Allow Python in Windows Firewall (Private + Public); keep both devices on the same network; try a phone hotspot |
| Dashboard shows "OLD server" | Close all old server windows and restart `real_app.py` |

## Limitations & Future Work

- Detection is per source IP; a distributed attack (DDoS) from many IPs needs aggregate detection
- Blocking happens at application level (HTTP 429), not at firewall level
- Data is stored in memory only
- Future: adaptive thresholds (mean + 3 sigma), database storage, firewall integration, email alerts

## Ethical Use

Run this tool **only on your own machine or lab network**. Never send flood traffic to systems you do not own.

## Documentation

See [`docs/DOCUMENTATION.md`](docs/DOCUMENTATION.md) for the detailed design, algorithm, API endpoints and testing.

## Author & Signature

**Asad Javed**  
Registration No: CSEC231102065 | BS Cyber Security | 7th Semester | Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan  
GitHub: https://github.com/YOUR-USERNAME | LinkedIn: YOUR LINKEDIN URL

*Signed: ______ Asad Javed ______*

## License

MIT License. See [LICENSE](LICENSE).
