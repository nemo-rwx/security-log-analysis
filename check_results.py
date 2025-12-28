import sqlite3

conn = sqlite3.connect("security_logs.db")
cur = conn.cursor()

cur.execute("""
SELECT ip, COUNT(*) 
FROM auth_logs 
WHERE status='FAILED' 
GROUP BY ip 
HAVING COUNT(*) >= 3
""")

rows = cur.fetchall()
for row in rows:
    print(row)

conn.close()
