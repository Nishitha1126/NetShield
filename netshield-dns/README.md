# NetShield DNS

NetShield DNS is a demonstration DNS security gateway with a React dashboard and a FastAPI backend. It inspects domains against a local threat list, applies heuristic checks for DGA-like domains and DNS tunneling, and provides a UDP DNS listener.

## Features

- Dashboard with query statistics, recent logs, and a domain inspection form.
- API for DNS inspection, query statistics and logs, and STIX indicator ingestion.
- UDP DNS listener on port `5353` inside the backend container.
- Heuristic detection for high-entropy/DGA-like domain labels and suspiciously long or high-entropy DNS queries.

## Run with Docker Compose

Requires Docker with the Compose plugin.

From the project directory:

```bash
docker compose up --build
```

Then open:

- Dashboard: <http://localhost:3000>
- API documentation: <http://localhost:8000/docs>

The API is available on host port `8000`. The UDP DNS listener is exposed on host port `5354` and forwarded to container port `5353`.

To stop the services, press `Ctrl+C`, or run `docker compose down` in another terminal.

## Run locally

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

To run the UDP listener, start it separately in another terminal:

```bash
cd backend
python dns_server.py
```

The listener binds to UDP port `5353`.

### Frontend

In another terminal:

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:3000>. The dashboard currently calls the API at `http://localhost:8000`; change that URL in `frontend/src/App.jsx` if the API is hosted elsewhere.

## API

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/v1/stats` | Query totals, blocked/allowed counts, active threat rules, and average latency. |
| `GET` | `/api/v1/dns/logs` | Up to 50 recent API DNS inspection results. |
| `POST` | `/api/v1/dns/resolve` | Inspect a domain. Accepts `domain`, and optional `qtype` and `transport`. |
| `POST` | `/api/v1/threats/stix-ingest` | Add domain indicators from a STIX bundle. |

Example inspection request:

```bash
curl -X POST http://localhost:8000/api/v1/dns/resolve \
  -H 'Content-Type: application/json' \
  -d '{"domain":"example.com","qtype":"A","transport":"UDP"}'
```

Example STIX ingestion request:

```bash
curl -X POST http://localhost:8000/api/v1/threats/stix-ingest \
  -H 'Content-Type: application/json' \
  -d @- <<'JSON'
{
  "stix_bundle": {
    "objects": [
      {
        "type": "indicator",
        "name": "Example indicator",
        "pattern": "[domain-name:value = 'bad.example']"
      }
    ]
  }
}
JSON
```

## Development notes

- The API stores query logs and ingested indicators in memory; they are cleared when the backend restarts.
- The current upstream lookup is a simulation that returns demonstration IP addresses rather than forwarding queries to a real upstream resolver. Treat this project as a prototype, not a production DNS service.
- The API and UDP listener initialize their threat lists independently.
