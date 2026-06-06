# FluxGuard — Fast-Flux Detection & Threat Intelligence Platform

FluxGuard is a real-time DNS monitoring, analysis, and threat intelligence platform designed to detect **Fast-Flux hosting networks**—a technique commonly used by botnets and phishing campaigns to mask backend command-and-control (C2) servers behind rapidly rotating proxy relays.

---

## Key Features

*   **Fixed ThreadPool Monitoring Engine**: Continuously resolves monitored domains using a 10-worker thread pool and a database-backed task queue scheduler.
*   **Fast-Flux Diagnostics (Score 0–100)**: Dynamically computes threat scores based on TTL averages (specifically low/suspicious TTLs under 60 seconds), IP rotation frequencies, and geographic country distributions.
*   **API Threat Intelligence & GeoIP**: Resolves IPs in bulk to countries and ASNs, and queries VirusTotal and AbuseIPDB in background loops with built-in API rate-limit pacing.
*   **Phishing Feed Ingestion**: Ingests active threat lists from OpenPhish and PhishTank to auto-match and flag malicious domains.
*   **Dynamic UI Settings Configurator**: Modify API keys, alerts levels, and detection thresholds in real time from the browser without server restarts.
*   **PDF Incident Reports**: Export professional incident summaries directly from the dashboard, detailing heuristic audits, resolved IP records, and alert logs.
*   **One-Command Docker Deployment**: Ready-to-go Docker configuration containerizing the FastAPI backend and HTML frontend with persistent volumes.

---

## Project Structure

*   `api.py` — FastAPI REST API serving endpoints and dashboard assets.
*   `cli.py` — Terminal helper to seed test domains, check statuses, and manage alerts.
*   `config.py` — Default settings configurations and attribute handlers.
*   `dashboard.html` — The main interactive threat dashboard.
*   `rotation_chart.html` — DNS IP rotation timeseries timeline view.
*   `modules/`
    *   `dns_engine.py` — Task queue thread pool and DNS resolver.
    *   `analyzer.py` — Heuristic scoring and alert escalation parser.
    *   `database.py` — SQLite models and aggregate dashboard routines.
    *   `feeds.py` — Threat list loaders (OpenPhish, PhishTank).
    *   `intel.py` — VirusTotal & AbuseIPDB client wrappers.
    *   `geo.py` — GeoIP batch client caching IP locations.
    *   `report_generator.py` — ReportLab PDF compiler.

---

## Getting Started

### Option A: Local Installation

1.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

2.  **Seed the database**:
    Initialize the SQLite database with test suspicious domains:
    ```bash
    python cli.py seed
    ```

3.  **Start the REST API server**:
    Start the server (optionally setting API keys as environment variables beforehand, or configuring them later in the dashboard UI):
    *   **PowerShell**:
        ```powershell
        $env:VIRUSTOTAL_API_KEY = "your_virustotal_key"
        $env:ABUSEIPDB_API_KEY = "your_abuseipdb_key"
        python api.py
        ```
    *   **Linux / macOS (Bash/Zsh)**:
        ```bash
        export VIRUSTOTAL_API_KEY="your_virustotal_key"
        export ABUSEIPDB_API_KEY="your_abuseipdb_key"
        python api.py
        ```
    *   **Windows CMD (cmd.exe)**:
        ```cmd
        set VIRUSTOTAL_API_KEY=your_virustotal_key
        set ABUSEIPDB_API_KEY=your_abuseipdb_key
        python api.py
        ```

4.  **Open the dashboard**:
    Navigate to `http://localhost:8000/` in your browser.

---

### Option B: One-Command Docker Deployment

To launch the entire platform inside containerized services (FastAPI + Dashboard + Persistent database & logs):

1.  **Run Docker Compose**:
    ```bash
    docker compose up --build
    ```

2.  **Inspect the Dashboard**:
    Go to `http://localhost:8000/`.

---

## CLI Usage Helper

You can check statuses and trigger manual tests directly from the console:

*   **View tracked domains**:
    ```bash
    python cli.py status
    ```
*   **Verify active DNS records**:
    ```bash
    python cli.py check <domain>
    ```
*   **Read security alerts**:
    ```bash
    python cli.py alerts
    ```
*   **Force threat analysis**:
    ```bash
    python cli.py analyze <domain_id>
    ```

---

## Settings Customization

You can update parameters from the UI, manually edit `db/settings.json`, or define environment variables. Environment variables take precedence over settings loaded from the JSON file. Configurable metrics include:
*   `VIRUSTOTAL_API_KEY` & `ABUSEIPDB_API_KEY` — API keys for VirusTotal and AbuseIPDB. If not configured in the JSON file/UI, they fallback to system environment variables (`VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY`).
*   `FLUX_TTL_THRESHOLD` — TTL under this threshold (in seconds) flags suspicion.
*   `FLUX_IP_ROTATION_THRESHOLD` — Minimum unique IPs resolved in a window to flag rotation.
*   `FLUX_GEO_COUNTRY_THRESHOLD` — Minimum country spans to flag distributed hosting.
*   `ALERT_SCORE_CRITICAL` / `HIGH` / `MEDIUM` — Risk boundaries governing alerts escalation.
