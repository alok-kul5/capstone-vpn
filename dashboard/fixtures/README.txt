Fixtures for testing dashboard.py on the laptop (never live data).
status_idle.json      : real read-only copy of the Pi's runtime/status.json (2026-10-06 07:42)
status_active.json    : the same file edited to show an active session (session, throughput); FIXTURE
security.jsonl        : real tail of the Pi's runtime/security.jsonl
security_attack.jsonl : hand-made warning/alert lines in security_log.py's format, to test severities; FIXTURE
