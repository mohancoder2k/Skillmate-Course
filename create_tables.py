from database import get_db_connection

conn = get_db_connection()
cursor = conn.cursor()
cursor.execute("""
    CREATE TABLE IF NOT EXISTS unit_progress (
        user_id INT NOT NULL,
        unit TINYINT NOT NULL,
        answers VARCHAR(20) NOT NULL DEFAULT '',
        score TINYINT NOT NULL DEFAULT 0,
        passed BOOLEAN NOT NULL DEFAULT FALSE,
        PRIMARY KEY (user_id, unit)
    )
""")
conn.commit()
cursor.close()
conn.close()
print("unit_progress table is ready.")
