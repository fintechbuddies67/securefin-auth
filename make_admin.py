import sqlite3

DATABASE = "securefin.db"

username = input("Enter the username to promote to admin: ").strip()

db = sqlite3.connect(DATABASE)
# Parameterized query (same T4 safe practice used throughout the app)
result = db.execute(
    "UPDATE users SET role = ? WHERE username = ?",
    ("admin", username),
)
db.commit()

if result.rowcount == 0:
    print(f"No user found with username '{username}'.")
else:
    print(f"Success: '{username}' is now an admin.")

db.close()

