# 🛡️ AI-Powered Email Threat Detection, GeoLocation & Forensic Intelligence Platform

> **AICTE/SIH Specification** — A production-grade email forensics platform that combines deep header analysis, hop-by-hop geolocation tracing, sender authentication (SPF/DKIM/DMARC), AI-powered threat classification, and graph-based campaign attribution.

## ✨ Features

- **Raw Email Forensics**: Ingest `.eml` files (upload, or fetch recent messages from a mailbox over IMAP), compute cryptographic hashes (MD5/SHA-1/SHA-256), parse all MIME headers, extract attachments and embedded URLs
- **Hop-by-Hop Geolocation**: Reconstruct SMTP relay chain, classify private vs public IPs, map every hop geographically
- **Sender Authentication**: Real-time SPF, DKIM, and DMARC validation via DNS queries
- **AI Threat Detection**: phishing/BEC classification with a TF-IDF + Gradient Boosting model plus heuristic features (the model is trained and cached on first run), homoglyph/lookalike-domain detection, URL analysis, and IP reputation (AbuseIPDB)
- **Composite Risk Scoring**: Explainable 0-100 risk score with weighted multi-factor analysis
- **Graph Attribution**: Campaign clustering and infrastructure mapping (NetworkX / Neo4j)
- **Interactive Dashboard**: World hop map (Leaflet), network graph (Cytoscape), risk gauges
- **Forensic Reports**: PDF generation with evidence integrity stamps
- **SOC Hub** (per case): extended analysis and legal/response exports, described below

## 🔒 Evidence Integrity with SHA-256

The platform enforces strict digital forensics chain-of-custody through SHA-256 evidence hashing:

- **Unique Cryptographic Fingerprint**: SHA-256 generates a 64-character hexadecimal fingerprint directly from the original uploaded `.eml` evidence file.
- **Pre-Processing Hashing**: The system calculates the SHA-256 digest from original file bytes BEFORE any parsing, header extraction, or body normalization occurs.
- **Tamper Detection**: Later verification compares raw uploaded file bytes against the original stored SHA-256 fingerprint to immediately flag any post-acquisition modifications.
- **Cryptographic Hash vs Encryption**: SHA-256 is a one-way cryptographic hash digest, not encryption. It guarantees evidence integrity without encrypting email content and cannot be reversed to reconstruct original emails.
- **Blockchain Readiness**: This SHA-256 evidence fingerprint serves as the unique evidence identifier and will be anchored to the permissioned blockchain evidence ledger in future phases.

## 📋 Evidence Chain of Custody

The platform maintains a **chronological, append-only record** of important evidence-handling events throughout the forensic lifecycle:

- **Evidence Acquired** — Original `.eml` file received and stored
- **SHA-256 Fingerprint Created** — Cryptographic evidence fingerprint recorded from original file bytes
- **Forensic Analysis Started / Completed** — Automated analysis pipeline execution
- **Report Generated** — Forensic PDF report produced
- **Evidence Integrity Verified / Failed** — Result of SHA-256 verification against the original fingerprint

### Key Properties
- **Append-only**: Custody events cannot be edited or deleted through the application UI or API.
- **Actor tracking**: Each event records who/what performed the action (currently `"System"` for all automated events).
- **SHA-256 association**: Evidence-related events reference the original SHA-256 fingerprint, maintaining the link between the custody trail and the evidence throughout its lifecycle.
- **No email content stored**: The custody record tracks *events*, not email content.
- **Blockchain-ready**: Each custody record contains `case_id + event_type + timestamp + actor + evidence_sha256` — designed for future integration with a permissioned blockchain for tamper-evident evidence tracking.

### API
```
GET /api/cases/{case_id}/custody    → Chronological custody event history
```

## 🧰 SOC Hub

Each case has a SOC Hub page (`/case/:id/soc`) backed by `/api/soc/*` endpoints:

| Module | What it does |
|--------|--------------|
| Quishing & image OCR | Decodes QR codes and OCRs images in attachments (uses `opencv-python`, `pyzbar` and `pytesseract` when installed, otherwise a mock fallback) |
| HTML smuggling inspector | Detects client-side payload assembly (`URL.createObjectURL`, hidden iframes, Base64 data URIs) and decodes and hashes the chunks |
| Crypto wallet tracker | Finds cryptocurrency wallet addresses in the message |
| Infrastructure fingerprinting | Extracts mailer (User-Agent, X-Mailer) and TLS cipher fingerprints from `Received` headers into the campaign graph |
| BSA Section 63 certificate | Generates a PDF evidence certificate under Section 63(4) of the Bharatiya Sakshya Adhiniyam, 2023 |
| I4C docket | Exports a JSON incident package in the structure used by the Indian Cyber Crime Coordination Centre |
| Abuse takedown notice | Drafts a takedown notice to the ISP or registrar for the offending IP or domain |
| YARA / Suricata rules | Generates YARA rules that match the email and attachments, and Suricata rules that block the originating IP |

```
POST /api/soc/analyze-extended/{case_id}
GET  /api/soc/bsa-certificate/{case_id}
GET  /api/soc/i4c-docket/{case_id}
GET  /api/soc/takedown-notice/{case_id}
GET  /api/soc/rules/{case_id}
```

## 🔌 Core API

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/api/analyze` | Upload and analyse an `.eml` file |
| `POST` | `/api/imap/fetch` | Fetch and analyse recent emails over IMAP (server, user, app password, limit) |
| `GET` | `/api/cases`, `/api/cases/{case_id}` | List cases / case detail |
| `GET` | `/api/cases/{case_id}/report` | Forensic PDF report |
| `POST` | `/api/cases/{case_id}/verify` | Re-hash an uploaded file against the stored SHA-256 |
| `GET` | `/api/cases/{case_id}/custody` | Chain-of-custody history |
| `GET` | `/api/graph` | Campaign attribution graph |
| `GET` | `/api/stats` | Dashboard statistics |

Interactive docs are at http://localhost:8000/docs.

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+

### Backend Setup
```bash
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/macOS
pip install -r requirements.txt
uvicorn app.main:app --reload
```

### Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

Optional extras for the SOC Hub image modules: `pip install opencv-python pyzbar pytesseract` (plus the Tesseract binary and `zbar` system libraries).

The frontend calls `http://localhost:8000/api` by default. Set `VITE_API_URL` to point it elsewhere.

### Tests

```bash
cd backend
pytest
```

### Sample emails

`data/samples/` holds four hand-made samples (BEC/CEO fraud, phishing, spoofed headers, legitimate), and `sample_emails/` holds 20 generated by `python generate_samples.py`. Upload any of them from the dashboard.

### Access
- **Backend API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Frontend**: http://localhost:5173

## 🏗️ Architecture

```
├── backend/
│   ├── app/
│   │   ├── main.py              # FastAPI application factory
│   │   ├── config.py            # Pydantic Settings configuration
│   │   ├── database.py          # SQLAlchemy async engine (SQLite/PostgreSQL)
│   │   ├── models.py            # ORM models
│   │   ├── schemas.py           # Pydantic v2 request/response schemas
│   │   ├── api/routes.py        # Core REST API (/api)
│   │   ├── routers/soc_routes.py # SOC Hub API (/api/soc)
│   │   └── services/
│   │       ├── eml_parser.py    # Email parsing & attachment/URL extraction
│   │       ├── hash_service.py  # MD5/SHA-1/SHA-256 evidence hashing
│   │       ├── custody_service.py # Chain of Custody event logging
│   │       ├── imap_ingester.py # IMAP mailbox ingestion
│   │       ├── hop_tracer.py    # SMTP relay chain analysis
│   │       ├── geo_resolver.py  # IP geolocation (MaxMind GeoLite2 / mock)
│   │       ├── auth_engine.py   # SPF/DKIM/DMARC validation
│   │       ├── homoglyph_detector.py # Lookalike domain detection
│   │       ├── url_analyzer.py  # Embedded URL analysis
│   │       ├── reputation.py    # IP reputation (AbuseIPDB / mock)
│   │       ├── nlp_engine.py    # TF-IDF + Gradient Boosting threat classifier
│   │       ├── risk_scorer.py   # Composite risk scoring
│   │       ├── graph_engine.py  # Campaign graph attribution (NetworkX / Neo4j)
│   │       ├── report_generator.py # Forensic PDF reports (ReportLab)
│   │       └── soc/             # SOC Hub modules (see above)
│   ├── data/                    # bundled GeoLite2 databases
│   ├── tests/                   # pytest suite
│   └── requirements.txt
├── frontend/                    # React 19 + TypeScript + Vite + Tailwind CSS 4
│   └── src/pages/               # Dashboard, AllCases, CaseDetail, SocHub, CampaignGraph, Reports
├── data/samples/                # Sample .eml files
├── sample_emails/               # Generated sample .eml files
├── generate_samples.py          # Sample email generator
├── docker-compose.yml           # Optional PostgreSQL + Neo4j
└── .env.example                 # Environment configuration template
```

## 🔧 Configuration

The platform runs **100% locally out-of-the-box** with zero configuration. All external services have built-in mock fallbacks:

| Service | Default | Production |
|---------|---------|------------|
| Database | SQLite | PostgreSQL via `DATABASE_URL` |
| Graph DB | NetworkX (in-memory) | Neo4j via `NEO4J_URI` |
| GeoIP | Bundled GeoLite2 database in `backend/data/` (mock if missing) | Your own MaxMind GeoLite2 via `GEOIP_DB_PATH` |
| IP Reputation | Mock scores | AbuseIPDB via `ABUSEIPDB_API_KEY` |

Copy `.env.example` to `.env` and configure as needed. `docker compose up -d` starts the optional PostgreSQL and Neo4j services. Set `DATABASE_URL` and `NEO4J_ENABLED=true` to use them.

## 📄 License

MIT License — Built for AICTE/SIH 2026

