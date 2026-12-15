# honeypot-alert-server

Central HTTP log collector for distributed honeypot sensors (such as `modbus-honeypot`). Receives JSON threat events, appends them to an NDJSON file (`events.jsonl`), and exposes an in-memory history endpoint.

## Endpoints

- `POST /api/alert` — Ingests a `ThreatAlert` JSON payload (`agent_id`, `attacker_ip`, `attack_type`, `raw_hex`, `timestamp`)
- `GET /api/alerts` — Returns the most recent 200 alerts as a JSON array

## Usage

```bash
go run main.go -addr 127.0.0.1:8080 -log events.jsonl
```
