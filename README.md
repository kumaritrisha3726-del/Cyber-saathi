# Cyber Saathi — Smart Scam & Phishing Detector

**Cyber Saathi** is a calm, plain-English scam and phishing checker built with Python Flask and accessible HTML/CSS/JS for students, families, and everyday users.

- **Project Mentor:** Mary Stella
- **Team:**
  - **Trisha** — AI & App Logic Lead
  - **Harith** — UI/UX & Media Lead
  - **Rahul** — Scam Research & Rules Lead
  - **Venya** — Testing, Content & Documentation

## Features
- **Plain-English Results:** Risk Level (`Low` / `Medium` / `High`) with `0–100` score, Scam Tactic label, jargon-free Red Flags, and calm Next Steps.
- **Deterministic URL & Message Engine (`detector.py`):** Checks missing HTTPS, raw IP addresses, URL shorteners, high-risk TLDs, excessive subdomains/hyphens, lookalike brand names, redirect/query traps, urgency/fear tricks, OTP/PIN/CVV traps, fake prize bait, and impersonation—with false-positive protection for legitimate sites.
- **Optional AI Hook:** Supports `CYBER_SAATHI_ENABLE_AI=1` and `CYBER_SAATHI_AI_API_KEY`, safely falling back to rules when offline or unconfigured.
- **Session History (`GET /api/history`):** SQLite-backed recent scans list.
- **Accessible UI & Shortcuts:** Dark-teal & slate theme, subtle `prefers-reduced-motion`-aware background, ~0.8s scan animation, 3 one-click sample presets (`Alt+1`, `Alt+2`, `Alt+3`), `Ctrl+Enter` to scan, and `Esc` to clear.

## Quick Start

```powershell
# 1. Create & activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run unit tests
pytest

# 4. Start the local server
python app.py
```

Open `http://127.0.0.1:5000` in your browser.
