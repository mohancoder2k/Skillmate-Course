
from database import get_db_connection

try:
    conn = get_db_connection()

    if conn.is_connected():
        print("SUCCESS! MySQL Connected!")

    conn.close()

except Exception as e:
    print("Database Connection Failed!")
    print(e)
