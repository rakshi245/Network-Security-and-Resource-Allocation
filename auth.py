import bcrypt
import re
from database import execute_query

def is_password_complex(password):
    """
    Checks if a password meets the complexity requirements.
    This version includes extra debugging prints.
    """
    print("DEBUG: --- EXECUTING THE LATEST VERSION of is_password_complex ---")

    if len(password) < 8:
        print("DEBUG: Returning from 'len < 8' check.")
        return (False, "Password must be at least 8 characters long.")
    if not re.search(r"[a-z]", password):
        print("DEBUG: Returning from 'lowercase' check.")
        return (False, "Password must contain at least one lowercase letter.")
    if not re.search(r"[A-Z]", password):
        print("DEBUG: Returning from 'uppercase' check.")
        return (False, "Password must contain at least one uppercase letter.")
    if not re.search(r"[0-9]", password):
        print("DEBUG: Returning from 'number' check.")
        return (False, "Password must contain at least one number.")
    if not re.search(r"[!@#$%^&*()-_=+[\]{};:'\",.<>/?~|`]", password):
        print("DEBUG: Returning from 'special character' check.")
        return (False, "Password must contain at least one special character.")
    
    print("DEBUG: All password checks passed. Returning success.")
    return (True, "Password is valid.")


def hash_password(password):
    """Hashes the provided password using bcrypt."""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

def check_password(hashed_password, user_password):
    """Checks if the user-provided password matches the stored hash."""
    if isinstance(hashed_password, str):
        hashed_password = hashed_password.encode('utf-8')
    return bcrypt.checkpw(user_password.encode('utf-8'), hashed_password)

def login(username, password):
    """Logs a user in by verifying their credentials."""
    query = "SELECT user_id, username, password_hash, role FROM Users WHERE username = %s"
    user = execute_query(query, (username,), fetch='one')
    
    if user and check_password(user[2], password):
        return {'user_id': user[0], 'username': user[1], 'role': user[3]}
    
    return None