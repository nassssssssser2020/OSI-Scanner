from flask import Flask, request
import sqlite3

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect('users.db')
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER, username TEXT, password TEXT)")
    conn.execute("INSERT OR IGNORE INTO users VALUES (1, 'admin', 'admin123'), (2, 'nasser', 'mypassword'), (3, 'user', '12345')")
    conn.commit()
    return conn

@app.route('/')
def index():
    id = request.args.get('id', '1')
    conn = get_db()
        # SECURE - parameterized query, user input is DATA not CODE
    query = "SELECT * FROM users WHERE id = ?"
    try:
        result = conn.execute(query, (id,)).fetchall()
        return f"Query: {query}<br><br>Result: {result}"
    except Exception as e:
        return f"Query: {query}<br><br>ERROR: {e}"

app.run(host='0.0.0.0', port=8000)
