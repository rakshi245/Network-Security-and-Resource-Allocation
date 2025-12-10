import mysql.connector
from mysql.connector import Error
import bcrypt


DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': 'root', 
    'database': 'network_system_db'
}

# DB_URI = (
#     f"mysql+mysqlconnector://{DB_CONFIG['user']}:{DB_CONFIG['password']}"
#     f"@{DB_CONFIG['host']}/{DB_CONFIG['database']}"
# )

# engine = create_engine(DB_URI)

def get_db_connection():
    """Establishes a connection to the MySQL database."""
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        return conn
    except Error as e:
        print(f"Error connecting to MySQL database: {e}")
        return None

def execute_query(query, params=(), fetch=None):
    """A helper function to execute database queries with proper transaction handling."""
    conn = get_db_connection()
    if conn is None:
        return None if fetch else False
        
    cursor = conn.cursor()
    try:
        cursor.execute(query, params)
        is_select_query = query.strip().upper().startswith('SELECT')

        if not is_select_query:
            conn.commit()
            if fetch == 'lastrowid':
                return cursor.lastrowid
            return True
        
        if fetch == 'one':
            return cursor.fetchone()
        if fetch == 'all':
            return cursor.fetchall()
        return True

    except Error as e:
        print(f"Error executing query: {e}")
        conn.rollback()
        return None if fetch else False
    finally:
        if conn and conn.is_connected():
            cursor.close()
            conn.close()

def setup_database():
    """Sets up the database, creating all tables with the final, complete schema."""
    queries = [
        """
        CREATE TABLE IF NOT EXISTS Users (
            user_id INT PRIMARY KEY AUTO_INCREMENT,
            username VARCHAR(255) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            role ENUM('Admin', 'Resource Manager', 'Network Security Engineer', 'Support', 'User') NOT NULL,
            last_known_ip VARCHAR(45) NULL -- ADDED: For the network connection simulator
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS Resources (
            resource_id INT PRIMARY KEY AUTO_INCREMENT,
            resource_type ENUM('VM', 'Storage', 'Bandwidth') NOT NULL,
            name VARCHAR(255) NOT NULL,
            capacity DECIMAL(10, 2) NOT NULL,
            unit VARCHAR(20) NOT NULL,
            details TEXT NULL, -- ADDED: For storing specific attributes (like RAM, etc.)
            status ENUM('Available', 'Allocated') NOT NULL DEFAULT 'Available',
            allocated_to_user_id INT,
            FOREIGN KEY (allocated_to_user_id) REFERENCES Users(user_id) ON DELETE SET NULL
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS FirewallRules (
            rule_id INT PRIMARY KEY AUTO_INCREMENT,
            source_ip VARCHAR(45) NOT NULL,
            destination_ip VARCHAR(45) NOT NULL,
            port INT NOT NULL,
            action ENUM('ALLOW', 'DENY') NOT NULL,
            is_temporary BOOLEAN NOT NULL DEFAULT FALSE, -- ADDED: For temporary rules
            expiry_timestamp DATETIME NULL -- ADDED: For temporary rules
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS Complaints (
            complaint_id INT PRIMARY KEY AUTO_INCREMENT,
            reported_by_user_id INT NOT NULL,
            issue_description TEXT NOT NULL,
            resource_id INT,
            status ENUM('Pending', 'In Progress', 'Resolved') NOT NULL DEFAULT 'Pending',
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
            assigned_to_user_id INT,
            resolution_notes TEXT,
            FOREIGN KEY (reported_by_user_id) REFERENCES Users(user_id),
            FOREIGN KEY (assigned_to_user_id) REFERENCES Users(user_id),
            FOREIGN KEY (resource_id) REFERENCES Resources(resource_id)
        );
        """,
        """
        CREATE TABLE IF NOT EXISTS Logs (
            log_id INT PRIMARY KEY AUTO_INCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            username VARCHAR(255) NOT NULL,
            action TEXT NOT NULL,
            severity ENUM('INFO', 'WARN', 'CRITICAL') NOT NULL
        );
        """
    ]
    
    for query in queries:
        execute_query(query)
    
    default_users = {
        'admin': ('Admin123!', 'Admin'),
        'res_manager': ('ResPass123!', 'Resource Manager'),
        'sec_engineer': ('SecPass123!', 'Network Security Engineer'),
        'support': ('SupPass123!', 'Support'),
        'user': ('UserPass123!', 'User')
    }

    for username, (password, role) in default_users.items():
        user_exists = execute_query("SELECT 1 FROM Users WHERE username = %s", (username,), fetch='one')
        if not user_exists:
            hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())
            execute_query(
                "INSERT INTO Users (username, password_hash, role) VALUES (%s, %s, %s)",
                (username, hashed_password.decode('utf-8'), role)
            )
            print(f"Default user '{username}' created with password '{password}'.")
