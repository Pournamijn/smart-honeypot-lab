# Smart Honeypot: Automated Attacker Classification and Response

A honeypot lab that lures attackers into fake SSH and Telnet services, records what they do, and automatically classifies, scores, and responds to each attacker. Every attack is shown on a live map.

## Description
Cowrie records everything an attacker does inside a fake Linux shell. Logs are shipped to Elasticsearch and viewed in Kibana. On top of that, a custom analyzer reads Cowrie's live event stream and turns raw events into decisions: what kind of attacker this is, how dangerous it is, whether to block it, and where it is on the map.

## Innovation
Standard Cowrie is a recorder. It does not decide anything. This project adds a response layer on top of it:

1. **Behaviour classification.** Each event is mapped to one of four attack types: port scan, brute force, compromise (a successful login), and malware download.
2. **Weighted strike scoring.** Each attacker accumulates strikes. A malware download counts as two strikes, because it is more serious than a failed login. Once an IP reaches three strikes, it is blocked.
3. **Automated response.** Blocking creates a firewall rule (`netsh` on Windows, `iptables` on Linux). For safety, rules are only printed unless you add `--apply`.
4. **Malware capture.** Download commands and file transfers are extracted and saved with the attacker's address, so the payload URLs can be reviewed.
5. **Attacker map.** Each attacker is placed on a Leaflet map with their attack types and block status. Private addresses on the lab network get labelled demo locations.

All thresholds (scan rate, brute-force count, strike limit) are settings at the top of `smart_analyzer.py`, so you can tune the detection without changing the logic.

## Pipeline
Cowrie (honeypot) -> Filebeat -> Elasticsearch -> Kibana, plus `smart_analyzer.py` reading Cowrie's JSON log.

## Run it
Requires Docker, Docker Compose, and Python 3.

```bash
cd cowrie-project
docker compose up -d            # start everything
docker compose up -d cowrie     # or only the honeypot
```

- Fake SSH: port 2222
- Fake Telnet: port 2223
- Kibana dashboard: http://localhost:5601

Run the analyzer:
```bash
python smart_analyzer.py cowrie-logs/cowrie.json            # live mode, Ctrl+C for summary and map
python smart_analyzer.py cowrie-logs/cowrie.json --once     # read once and exit
python smart_analyzer.py cowrie-logs/cowrie.json --apply    # also create real firewall rules (needs admin/root)
```

Stop everything with `docker compose down`.

## Limitations
- Classification is rule-based (thresholds and patterns), not machine learning.
- Locations come from a public IP lookup service, so the map needs internet access.
- The analyzer prints attempted passwords in its alerts, so treat its console output as sensitive.

## Security note
This is a local lab. Elasticsearch security is disabled for convenience, so do not expose these ports to the internet.

## Tech
Cowrie, Docker, Elasticsearch 8.17, Kibana, Filebeat, Python, Leaflet
