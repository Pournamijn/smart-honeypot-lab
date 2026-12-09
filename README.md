# Smart Honeypot Lab (Cowrie + ELK + Attack Analyzer)

A honeypot that lures attackers into fake SSH and Telnet services, records what they do, and analyses the logs. The analyzer classifies each attacker (port scan, brute force, compromise, malware download), blocks repeat offenders, and draws an attacker map.

## Pipeline
Cowrie (honeypot) -> Filebeat -> Elasticsearch -> Kibana, plus `smart_analyzer.py` on the Cowrie JSON log.

## Run it
Requires Docker and Docker Compose.

```bash
cd cowrie-project
docker compose up -d            # start everything
docker compose up -d cowrie     # or only the honeypot
```

- Fake SSH: port 2222
- Fake Telnet: port 2223
- Kibana dashboard: http://localhost:5601

Analyzer (Python 3):
```bash
python smart_analyzer.py cowrie-logs/cowrie.json            # live mode, Ctrl+C for summary and map
python smart_analyzer.py cowrie-logs/cowrie.json --once     # read once and exit
```
Firewall rules are only printed by default. Add `--apply` to create them (needs admin/root).

Stop with `docker compose down`.

## Security note
This is a local lab. Elasticsearch security is disabled for convenience, so do not expose these ports to the internet.

## Tech
Cowrie, Docker, Elasticsearch 8.17, Kibana, Filebeat, Python
