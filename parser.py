import re
import sqlite3

LOG_FILE = "auth.log"
DB_FILE = "security_logs.db"

pattern = re.compile(
    r'(\w+ \d+ \d+:\d+:\d+).*Failed password for (\w+) from ([\d.]+)'
)

events = []

with open(LOG_FILE, "r") as file:
    for line in file:
        match = pattern.search(line)
        if match:
            events.append((
                match.group(1),
                match.group(2),
                match.group(3),
                "FAILED"
            ))

conn = sqlite3.connect(DB_FILE)
cur = conn.cursor()

cur.execute("""
CREATE TABLE IF NOT EXISTS auth_logs (
    time TEXT,
    user TEXT,
    ip TEXT,
    status TEXT
)
""")

cur.executemany(
    "INSERT INTO auth_logs VALUES (?, ?, ?, ?)",
    events
)

conn.commit()
conn.close()

print("Log parsing completed successfully.")
