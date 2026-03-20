"""
setup.py — Run once to:
  1. Create DB tables (via schema.sql)
  2. Insert a default admin account  (admin / Admin@1234)

Usage:
    python setup.py
"""
import os, sys, bcrypt, mysql.connector
from dotenv import dotenv_values

ENV_FILE = os.path.join(os.path.dirname(__file__), '.env')
SQL_FILE = os.path.join(os.path.dirname(__file__), 'schema.sql')

def main():
    if not os.path.exists(ENV_FILE):
        import shutil
        shutil.copy(ENV_FILE, ENV_FILE)
        print("[+] Created .env from .env.example — edit DB credentials then re-run.")
        sys.exit(0)

    cfg = dotenv_values(ENV_FILE)

    try:
        conn = mysql.connector.connect(
            host=cfg.get('DB_HOST', 'localhost'),
            port=int(cfg.get('DB_PORT', 3306)),
            user=cfg.get('DB_USER', 'root'),
            password=cfg.get('DB_PASSWORD', ''),
        )
        cursor = conn.cursor()

        with open(SQL_FILE, 'r') as f:
            sql = f.read()
        for stmt in sql.split(';'):
            stmt = stmt.strip()
            if stmt:
                cursor.execute(stmt)
        conn.commit()
        print("[+] Database schema applied")

        cursor.execute("USE ecommerce_db")
        cursor.execute("SELECT id FROM admins WHERE username = 'admin'")
        if not cursor.fetchone():
            pw_hash = bcrypt.hashpw(b'Admin@1234', bcrypt.gensalt()).decode()
            cursor.execute(
                "INSERT INTO admins (username, email, password_hash) VALUES (%s, %s, %s)",
                ('admin', 'admin@ecommerce.com', pw_hash)
            )
            conn.commit()
            print("[+] Default admin created  →  username: admin  |  password: Admin@1234")
        else:
            print("[=] Admin account already exists — skipping")

        cursor.close()
        conn.close()
        print("\n✅  Setup complete! Run:  python app.py")

    except mysql.connector.Error as e:
        print(f"[!] MySQL error: {e}")
        print("    → Check DB credentials in .env and try again.")
        sys.exit(1)

if __name__ == '__main__':
    main()