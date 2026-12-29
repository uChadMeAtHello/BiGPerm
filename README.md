# BiGPerm v8.0.0

Local-only BGP Routing & Enclave Constellation Mapper optimized for Xpanse IPv4-range exports, live RIPE RIS origin/neighbor telemetry, and CAIDA AS-to-Organization dual-attribution auditing.

## Quick Start (Docker Desktop on Windows / Linux)

    cd bigperm_v8_0_0
    docker compose up --build -d

Open http://127.0.0.1:8000 in your browser.

## Run Locally Without Docker

    cd bigperm_v8_0_0
    python app.py

## Run Automated Unit Tests

    cd bigperm_v8_0_0
    python -m unittest discover -s tests -v
