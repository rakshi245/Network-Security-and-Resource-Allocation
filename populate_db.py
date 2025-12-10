# populate_db.py
import mysql.connector
from mysql.connector import Error
import bcrypt
from faker import Faker
import random
from datetime import datetime, timedelta
from database import DB_CONFIG

NUM_USERS = 20
NUM_RESOURCES = 30
NUM_FIREWALL_RULES = 15
NUM_COMPLAINTS = 25
NUM_LOGS = 500

fake = Faker()

def execute_many(query, data_list):
    """Helper to insert many rows at once."""
    if not data_list: return
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor()
        cursor.executemany(query, data_list)
        conn.commit()
    except Error as e:
        print(f"Error inserting data: {e}")
    finally:
        if conn and conn.is_connected():
            cursor.close()
            conn.close()

def reset_database():
    """Clears all data from the tables."""
    print("Resetting database...")
    tables = ['Complaints', 'Logs', 'FirewallRules', 'Resources', 'Users']
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        cursor = conn.cursor()
        cursor.execute("SET FOREIGN_KEY_CHECKS = 0;")
        for table in tables:
            cursor.execute(f"TRUNCATE TABLE {table};")
            print(f"Table '{table}' cleared.")
        cursor.execute("SET FOREIGN_KEY_CHECKS = 1;")
        conn.commit()
    except Error as e:
        print(f"Error resetting database: {e}")
    finally:
        if conn and conn.is_connected():
            cursor.close()
            conn.close()

def generate_users():
    """Generates a list of users with hashed passwords."""
    print(f"Generating {NUM_USERS} users...")
    users = []
    default_users = {
        'admin': ('Admin123!', 'Admin'), 'res_manager': ('ResPass123!', 'Resource Manager'),
        'sec_engineer': ('SecPass123!', 'Network Security Engineer'), 'support': ('SupPass123!', 'Support')
    }
    for username, (password, role) in default_users.items():
        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        users.append((username, hashed_pw, role))

    roles = ['Resource Manager', 'Network Security Engineer', 'Support', 'User']
    for _ in range(NUM_USERS - len(default_users)):
        username = fake.user_name()
        password = "Password123!"
        hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
        role = random.choice(roles)
        users.append((username, hashed_pw, role))
    
    query = "INSERT INTO Users (username, password_hash, role) VALUES (%s, %s, %s)"
    execute_many(query, users)
    print("Users generated.")

def generate_resources(user_ids):
    print(f"Generating {NUM_RESOURCES} resources...")
    resources = []
    res_types = ['VM', 'Storage', 'Bandwidth']
    for i in range(NUM_RESOURCES):
        res_type = random.choice(res_types)
        name = f"{res_type.replace(' ', '')}-{fake.word().capitalize()}-{i+1}"
        details = None
        if res_type == 'VM':
            cores, ram, storage = random.choice([2, 4, 8, 16]), random.choice([8, 16, 32, 64]), random.choice([100, 250, 500])
            details, capacity, unit = f"Cores: {cores}, RAM: {ram}GB, Storage: {storage}GB", cores, 'Cores'
        elif res_type == 'Storage':
            capacity, unit = random.choice([500, 1000, 5000]), 'GB'
        elif res_type == 'Bandwidth':
            capacity, unit = random.choice([100, 500, 1000]), 'Mbps'
            purpose = random.choice(['Guest Wi-Fi', 'Video Conferencing', 'General Use', 'Server Uplink'])
            details = f"Purpose: {purpose}"
        
        status = 'Allocated' if random.random() < 0.6 else 'Available'
        allocated_to = random.choice(user_ids) if status == 'Allocated' else None
        
        resources.append((res_type, name, capacity, unit, details, status, allocated_to))
        
    query = "INSERT INTO Resources (resource_type, name, capacity, unit, details, status, allocated_to_user_id) VALUES (%s, %s, %s, %s, %s, %s, %s)"
    execute_many(query, resources)
    print("Resources generated.")

def generate_firewall_rules():
    print(f"Generating {NUM_FIREWALL_RULES} firewall rules...")
    rules = []
    for _ in range(NUM_FIREWALL_RULES):
        rules.append((fake.ipv4(), fake.ipv4(), random.choice([22, 80, 443, 3306, 8080]), random.choice(['ALLOW', 'DENY'])))
    query = "INSERT INTO FirewallRules (source_ip, destination_ip, port, action) VALUES (%s, %s, %s, %s)"
    execute_many(query, rules)
    print("Firewall rules generated.")
    
def generate_complaints(all_users, all_resource_ids):
    print(f"Generating {NUM_COMPLAINTS} complaints...")
    users_by_role = {'User': [], 'Support': [], 'Admin': []}
    for uid, uname, role in all_users:
        if role in users_by_role: users_by_role[role].append({'id': uid, 'username': uname})

    if not users_by_role['User']:
        print("No users with 'User' role to generate complaints for.")
        return
        
    complaints = []
    statuses = ['Pending', 'In Progress', 'Resolved']
    for _ in range(NUM_COMPLAINTS):
        reporter = random.choice(users_by_role['User'])
        status = random.choice(statuses)
        assignee = random.choice(users_by_role['Support'] + users_by_role['Admin']) if status != 'Pending' else None
        
        resource_id = random.choice(all_resource_ids) if all_resource_ids and random.random() > 0.5 else None
        
        complaints.append((reporter['id'], fake.sentence(nb_words=10), resource_id, status, assignee['id'] if assignee else None, fake.sentence() if status == 'Resolved' else None))
    
    query = "INSERT INTO Complaints (reported_by_user_id, issue_description, resource_id, status, assigned_to_user_id, resolution_notes) VALUES (%s, %s, %s, %s, %s, %s)"
    execute_many(query, complaints)
    print("Complaints generated.")

def generate_logs(all_users):
    print(f"Generating {NUM_LOGS} logs...")
    logs = []
    actions_by_role = {
        'Admin': ['User logged in', 'User logged out', 'Created new user', 'Viewed System Logs'],
        'Resource Manager': ['User logged in', 'User logged out', 'Added resource', 'Allocated resource', 'Released resource'],
        'Network Security Engineer': ['User logged in', 'User logged out', 'Added firewall rule'],
        'Support': ['User logged in', 'User logged out', 'Updated complaint status'],
        'User': ['User logged in', 'Logged a new complaint', 'User logged out']
    }
    start_date = datetime.now() - timedelta(days=90)
    for _ in range(NUM_LOGS):
        uid, user, role = random.choice(all_users)
        action = random.choice(actions_by_role.get(role, ['User logged in']))
        severity = 'CRITICAL' if 'Failed' in action else 'INFO'
        log_time = fake.date_time_between(start_date=start_date) if random.random() > 0.85 else fake.date_time_between(start_date=start_date).replace(hour=random.randint(9, 17))
        if random.random() < 0.03: action, severity = 'Failed login attempt', 'CRITICAL'
        logs.append((log_time, user, action, severity))
    query = "INSERT INTO Logs (timestamp, username, action, severity) VALUES (%s, %s, %s, %s)"
    execute_many(query, logs)
    print("Logs generated.")

if __name__ == "__main__":
    print("Starting synthetic data population...")
    reset_database()
    generate_users()
    
    conn = mysql.connector.connect(**DB_CONFIG)
    cursor = conn.cursor()
    cursor.execute("SELECT user_id, username, role FROM Users")
    all_users = cursor.fetchall()
    user_ids = [u[0] for u in all_users]
    
    generate_resources(user_ids)
    
    cursor.execute("SELECT resource_id FROM Resources")
    all_resource_ids = [r[0] for r in cursor.fetchall()]
    
    generate_firewall_rules()
    generate_complaints(all_users, all_resource_ids)
    generate_logs(all_users)
    
    cursor.close()
    conn.close()
    
    print("\nDatabase has been successfully populated with synthetic data!")