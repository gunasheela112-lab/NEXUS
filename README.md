# NEXUS

**Network & Cybersecurity Intelligence Platform**

NEXUS is a modular platform for observing network health, understanding connectivity, keeping monitoring history, and progressively adding evidence-based cybersecurity intelligence.

## Current capabilities

- Read-only discovery of local network interfaces, IP addresses, and traffic counters.
- TCP connectivity checks to configured public endpoints.
- Timestamped SQLite snapshots of interface statistics.
- Traffic-counter comparisons between the two latest snapshots.
- A browser-based monitoring dashboard.

## Run NEXUS on Windows

Open Command Prompt in the project folder. The commands below assume the virtual environment is stored in `.venv`.

```bat
.venv\Scripts\activate
python -m pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

When the server reports that it is running, open these addresses in your browser:

- Dashboard: http://127.0.0.1:8000/dashboard
- API documentation: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/health

Keep the Command Prompt window open while using the dashboard. Press `Ctrl+C` in that window to stop the server.

## Save traffic history

Open the dashboard and select **Save snapshot**. Save at least two snapshots at different times to see traffic-counter differences. The local SQLite database is created under `data/nexus.db` by default.

## Run automated tests

```bat
python -m pytest -q
```

## Safety and scope

The current monitoring features are read-only. NEXUS does not change network settings, block devices, or perform active network scanning. Only monitor networks you are authorised to observe. Traffic comparisons use operating-system counters; they do not represent packet-content inspection.

## Development

See [Development Status](docs/development-status.md) for the current implementation milestone and planned next steps.
