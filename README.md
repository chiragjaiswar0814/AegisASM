# AegisASM

## Vision
AegisASM aims to provide a lightweight, self-hosted alternative to expensive EASM platforms.

## Architecture
AegisASM is a modular, multi-stage pipeline designed for repeatable collection, enrichment, and reporting.

```
                +-------------------+
                |     Discovery     |
                |  - brute force    |
                |  - crt.sh CT logs |
                +---------+---------+
                          |
                          v
                +-------------------+
                |    Enrichment     |
                |  - Shodan lookup  |
                |  - ports/banners  |
                +---------+---------+
                          |
                          v
                +-------------------+
                |     Analysis      |
                |  - exposed .git   |
                |  - admin panels   |
                +---------+---------+
                          |
                          v
                +-------------------+
                |     Alerting      |
                |  - Discord/Slack  |
                |  - JSON summary   |
                +-------------------+
```

## Getting Started

### 1) Install

```bash
python -m venv .venv
.venv\\Scripts\\activate
pip install -r requirements.txt
```

### 2) Configure API keys

Create a `.env` file in the project root:

```env
SHODAN_API_KEY=YOUR_SHODAN_KEY
DISCORD_WEBHOOK=YOUR_DISCORD_WEBHOOK_URL
```

### 3) Run a scan

```bash
python main.py example.com
```

Optional flags:

```bash
python main.py example.com --wordlist wordlist.txt --threads 100
```

### 4) Persistence

Each run is stored in `results.sqlite` so results can be compared over time.

## Philosophy
AegisASM follows a Defense in Depth mindset and is designed for Continuous Monitoring of externally exposed assets.

## Contributors
- Cascade
