from database import execute_query
from auth import hash_password, is_password_complex, check_password
from datetime import datetime, timedelta
import random  # <-- ADD THIS IMPORT AT THE TOP


class LogManager:
    @staticmethod
    def add_log(username, action, severity='INFO'):
        execute_query("INSERT INTO Logs (username, action, severity) VALUES (%s, %s, %s)", (username, action, severity))

    @staticmethod
    def view_logs():
        return execute_query("SELECT log_id, timestamp, username, action, severity FROM Logs ORDER BY timestamp DESC", fetch='all')

class UserManager:
    @staticmethod
    def add_user(username, password, role, actor_username):
        if not username or username[0].isdigit():
            return False, "Error: Username cannot be empty and must not start with a number."
        if role not in ['Admin', 'ResourceManager', 'Network Security Engineer', 'Support', 'User']:
            return False, "Invalid role specified."
        
        is_valid, message = is_password_complex(password)
        if not is_valid:
            return False, message

        if execute_query("SELECT 1 FROM Users WHERE username = %s", (username,), fetch='one'):
            return False, "Username already exists."
        
        unique_ip = None
        for _ in range(100): # Try up to 100 times to find a unique IP
            # Generate a realistic public-style IP address
            ip_parts = [str(random.randint(1, 223)) for _ in range(4)]
            random_ip = ".".join(ip_parts)
            
            # Check if this IP is already in use
            if not execute_query("SELECT 1 FROM Users WHERE last_known_ip = %s", (random_ip,), fetch='one'):
                unique_ip = random_ip
                break # Found a unique IP, exit the loop
        
        if not unique_ip:
            return False, "Could not generate a unique IP address for the user. Please try again."
            
        hashed_pw = hash_password(password)
        execute_query(
            "INSERT INTO Users (username, password_hash, role, last_known_ip) VALUES (%s, %s, %s, %s)",
            (username, hashed_pw.decode('utf-8'), role, unique_ip)
        )
        LogManager.add_log(actor_username, f"Created new user: {username} with role: {role} and IP: {unique_ip}")
        return True, f"User '{username}' created successfully."
    
    @staticmethod
    def change_password(user_id, current_password, new_password, actor_username):
        print(f"DEBUG: Checking the imported function in managers.py...")
        print(f"DEBUG: The type of 'is_password_complex' is: {type(is_password_complex)}")
        print(f"DEBUG: The value of 'is_password_complex' is: {repr(is_password_complex)}")
        is_valid, message = is_password_complex(new_password)
        if not is_valid:
            return False, message

        user = execute_query("SELECT password_hash FROM Users WHERE user_id = %s", (user_id,), fetch='one')
        if not user:
            return False, "User not found."
        
        current_hash = user[0]
        if not check_password(current_hash, current_password):
            return False, "Incorrect current password."

        new_hashed_pw = hash_password(new_password)
        execute_query(
            "UPDATE Users SET password_hash = %s WHERE user_id = %s",
            (new_hashed_pw.decode('utf-8'), user_id)
        )
        
        LogManager.add_log(actor_username, "User changed their own password")
        return True, "Password changed successfully."

    @staticmethod
    def list_users():
        return execute_query("SELECT user_id, username, role, last_known_ip FROM Users", fetch='all')


    @staticmethod
    def delete_user(user_id_to_delete, actor_username, confirmed=False):
        """
        Deletes a user. If the user has allocated resources, it requires confirmation.
        If confirmed, it first releases the resources then deletes the user.
        """
        user_info = execute_query("SELECT username FROM Users WHERE user_id = %s", (user_id_to_delete,), fetch='one')
        if not user_info:
            return {'status': 'error', 'message': f"User with ID {user_id_to_delete} not found."}
        
        username_to_delete = user_info[0]
        if username_to_delete == 'admin':
            return {'status': 'error', 'message': "Cannot delete the primary admin account."}

        allocated_resources = ResourceManager.get_allocated_resources_for_user(user_id_to_delete)
        
        if allocated_resources and not confirmed:
            return {
                'status': 'confirmation_required',
                'message': f"Warning: User '{username_to_delete}' has {len(allocated_resources)} resource(s) allocated.",
                'data': allocated_resources
            }

        if allocated_resources:
            ResourceManager.release_all_resources_for_user(user_id_to_delete, actor_username)
            LogManager.add_log(actor_username, f"Auto-released all resources for user '{username_to_delete}' during deletion.", 'WARN')

        execute_query("DELETE FROM Users WHERE user_id = %s", (user_id_to_delete,))
        LogManager.add_log(actor_username, f"Deleted user: {username_to_delete} (ID: {user_id_to_delete})", 'WARN')
        
        return {'status': 'success', 'message': f"User '{username_to_delete}' and all their resource allocations have been deleted."}



class ResourceManager:
    @staticmethod
    def add_resource(res_type, name, capacity, unit, details, actor_username):
        """Adds a new resource, including its specific details, to the database."""
        query = """
            INSERT INTO Resources (resource_type, name, capacity, unit, details, status) 
            VALUES (%s, %s, %s, %s, %s, 'Available')
        """
        params = (res_type, name, capacity, unit, details)
        execute_query(query, params)
        LogManager.add_log(actor_username, f"Added resource: {name} ({res_type})")
        return True, f"Resource '{name}' added."

    @staticmethod
    def list_resources(filter_by='all'):
        """Lists resources and fetches the 'details' column."""
        query = """
            SELECT r.resource_id, r.resource_type, r.name, r.capacity, 
                   r.unit, r.status, u.username, r.details
            FROM Resources r 
            LEFT JOIN Users u ON r.allocated_to_user_id = u.user_id
        """
        if filter_by == 'available':
            query += " WHERE r.status = 'Available'"
        return execute_query(query, fetch='all')

    @staticmethod
    def allocate_resource(resource_id, user_id, actor_username):
        resource = execute_query("SELECT status FROM Resources WHERE resource_id = %s", (resource_id,), fetch='one')
        if not resource:
            return False, f"Error: Resource with ID {resource_id} does not exist."
        if resource[0] != 'Available':
            return False, f"Error: Resource ID {resource_id} is already allocated or under maintenance."
        user_exists = execute_query("SELECT 1 FROM Users WHERE user_id = %s", (user_id,), fetch='one')
        if not user_exists:
            return False, f"Error: User with ID {user_id} does not exist."
        
        execute_query("UPDATE Resources SET status = 'Allocated', allocated_to_user_id = %s WHERE resource_id = %s",(user_id, resource_id))
        LogManager.add_log(actor_username, f"Allocated resource ID {resource_id} to user ID {user_id}")
        return True, f"Resource ID {resource_id} allocated successfully to user ID {user_id}."
    
    @staticmethod
    def release_resource(resource_id, actor_username):
        execute_query("UPDATE Resources SET status = 'Available', allocated_to_user_id = NULL WHERE resource_id = %s",(resource_id,))
        LogManager.add_log(actor_username, f"Released resource ID {resource_id}")
        return True, "Resource released successfully."

    @staticmethod
    def delete_resource(resource_id, actor_username):
        query = "SELECT status, allocated_to_user_id FROM Resources WHERE resource_id = %s"
        resource = execute_query(query, (resource_id,), fetch='one')

        if not resource:
            return False, f"Error: Resource with ID {resource_id} does not exist."

        resource_status = resource[0]
        allocated_user_id = resource[1]
        
        if resource_status == 'Allocated':
            error_message = f"Error: Cannot delete resource ID {resource_id}. It is currently allocated to User ID {allocated_user_id}. Please release it first."
            return False, error_message

        delete_query = "DELETE FROM Resources WHERE resource_id = %s"
        execute_query(delete_query, (resource_id,))
        
        LogManager.add_log(actor_username, f"Deleted resource ID {resource_id}", severity='WARN')
        return True, f"Resource ID {resource_id} has been successfully deleted."
    
    @staticmethod
    def get_allocated_resources_for_user(user_id):
        """Fetches a list of resources allocated to a specific user."""
        query = "SELECT resource_id, name, resource_type FROM Resources WHERE allocated_to_user_id = %s"
        return execute_query(query, (user_id,), fetch='all')

    @staticmethod
    def release_all_resources_for_user(user_id, actor_username):
        """Releases all resources allocated to a specific user."""
        query = "UPDATE Resources SET status = 'Available', allocated_to_user_id = NULL WHERE allocated_to_user_id = %s"
        execute_query(query, (user_id,))
        LogManager.add_log(actor_username, f"Released all resources for user ID {user_id}.")
        return True


class FirewallManager:
    @staticmethod
    def add_rule(source_ip, dest_ip, port, action, actor_username, is_temporary=False, expiry_timestamp=None):
        query = """
            INSERT INTO FirewallRules 
            (source_ip, destination_ip, port, action, is_temporary, expiry_timestamp) 
            VALUES (%s, %s, %s, %s, %s, %s)
        """
        params = (source_ip, dest_ip, port, action.upper(), is_temporary, expiry_timestamp)
        execute_query(query, params)
        
        log_message = f"Added firewall rule: {action.upper()} {source_ip} -> {dest_ip}:{port}"
        if is_temporary:
            log_message += f" (Temporary, expires at {expiry_timestamp})"
            
        LogManager.add_log(actor_username, log_message)
        return True, "Firewall rule added."

    @staticmethod
    def list_rules():
        query = """
            SELECT rule_id, source_ip, destination_ip, port, action, is_temporary, expiry_timestamp 
            FROM FirewallRules
        """
        return execute_query(query, fetch='all')
    @staticmethod
    def delete_rule(rule_id, actor_username):
        """Deletes a firewall rule by its ID."""
        rule_exists = execute_query("SELECT 1 FROM FirewallRules WHERE rule_id = %s", (rule_id,), fetch='one')
        if not rule_exists:
            return False, f"Error: Firewall Rule with ID {rule_id} not found."

        execute_query("DELETE FROM FirewallRules WHERE rule_id = %s", (rule_id,))
        LogManager.add_log(actor_username, f"Deleted firewall rule with ID: {rule_id}", severity='WARN')
        return True, f"Firewall Rule ID {rule_id} deleted successfully."

class ComplaintManager:
    @staticmethod
    def log_complaint(user_id, issue, resource_id=None):
        execute_query("INSERT INTO Complaints (reported_by_user_id, issue_description, resource_id) VALUES (%s, %s, %s)", (user_id, issue, resource_id))
        LogManager.add_log(execute_query("SELECT username FROM Users WHERE user_id = %s", (user_id,), fetch='one')[0], "Logged a new complaint")
        return True, "Complaint logged successfully."
    
    @staticmethod
    def view_complaints(filter_status=None):
        query = """SELECT c.complaint_id, u_rep.username, c.issue_description, c.status, c.created_at, u_ass.username
                   FROM Complaints c
                   JOIN Users u_rep ON c.reported_by_user_id = u_rep.user_id
                   LEFT JOIN Users u_ass ON c.assigned_to_user_id = u_ass.user_id"""
        params = ()
        if filter_status and filter_status in ['Pending', 'In Progress', 'Resolved']:
            query += " WHERE c.status = %s"
            params = (filter_status,)
        query += " ORDER BY c.created_at DESC"
        return execute_query(query, params, fetch='all')

    @staticmethod
    def update_complaint(complaint_id, new_status, notes, actor_id):
        execute_query("UPDATE Complaints SET status=%s, resolution_notes=%s, assigned_to_user_id=%s WHERE complaint_id=%s",(new_status, notes, actor_id, complaint_id))
        LogManager.add_log(execute_query("SELECT username FROM Users WHERE user_id = %s", (actor_id,), fetch='one')[0], f"Updated complaint ID {complaint_id} to {new_status}")
        return True, "Complaint status updated."

class ReportManager:
    @staticmethod
    def generate_resource_utilization():
        query = "SELECT resource_type, status, COUNT(*) FROM Resources GROUP BY resource_type, status"
        return execute_query(query, fetch='all')
    
    @staticmethod
    def generate_complaint_summary():
        query = "SELECT status, COUNT(*) FROM Complaints GROUP BY status"
        return execute_query(query, fetch='all')
    

# class SecurityManager:
#     @staticmethod
#     def check_log_anomalies():
#         """
#         Loads the trained model and checks recent logs for anomalies.
#         Returns a list of anomalous log entries.
#         """
#         BRUTE_FORCE_THRESHOLD = 4 # How many failed attempts trigger an alert
#         BRUTE_FORCE_TIMEFRAME = pd.Timedelta(minutes=5) # Within what time frame
       
#         try:
#             model = joblib.load('anomaly_detector.joblib')
#             encoder = joblib.load('log_encoder.joblib')
#         except FileNotFoundError:
#             return None, "Model not found. Please run train_model.py first."

#         # UPDATED STEP 1: Fetch recent logs WITH user roles using a LEFT JOIN
#         query = """
#             SELECT l.log_id, l.timestamp, l.username, u.role, l.action, l.severity 
#             FROM Logs l
#             LEFT JOIN Users u ON l.username = u.username
#             ORDER BY l.timestamp DESC 
#             LIMIT 50
#         """
#         try:
#             # We use the SQLAlchemy engine defined in config.py
#             df_recent = pd.read_sql(query, engine)
#         except Exception as e:
#             return None, f"Database error via SQLAlchemy engine: {e}"

#         if df_recent.empty:
#             return [], "No recent logs to check."

#         # Step 2: Get initial anomalies from the ML model (same as before)
#         df_recent['timestamp'] = pd.to_datetime(df_recent['timestamp'])
#         df_recent['hour_of_day'] = df_recent['timestamp'].dt.hour
#         df_recent['day_of_week'] = df_recent['timestamp'].dt.dayofweek
        
#         categorical_cols = ['username', 'action', 'severity']
#         # Note: We need to add 'role' to the original DataFrame for the encoder to work
#         df_to_encode = df_recent[categorical_cols].fillna('Unknown') # Handle cases where user might not exist
        
#         # We need to re-structure the feature engineering slightly to match the training
#         # For simplicity, we assume the original encoder didn't include the 'role' column.
#         # This part remains focused on the original features for the ML model.
#         encoded_cols = encoder.transform(df_to_encode)
#         encoded_df = pd.DataFrame(encoded_cols, columns=encoder.get_feature_names_out(categorical_cols))
        
#         X_check = pd.concat([df_recent[['hour_of_day', 'day_of_week']], encoded_df], axis=1)

#         predictions = model.predict(X_check)
#         anomalous_indices = df_recent.index[predictions == -1]
#         potential_anomalies = df_recent.loc[anomalous_indices]

#         if potential_anomalies.empty:
#             return [], "Check complete. No statistical anomalies found."

#         # STEP 3: Apply business rules to filter for CONFIRMED threats
#         confirmed_threats = []
        
#         # Rule 1: Flag any failed login for a privileged user (role is not 'User')
#         privileged_failures = potential_anomalies[
#             (potential_anomalies['action'] == 'Failed login attempt') &
#             (potential_anomalies['role'] != 'User')
#         ]
#         if not privileged_failures.empty:
#             confirmed_threats.append(privileged_failures)

#         # Rule 2: Flag multiple failed logins for ANY user in a short timeframe
#         failed_logins = potential_anomalies[potential_anomalies['action'] == 'Failed login attempt']
#         # Group by username to check for brute-force attacks on a per-user basis
#         for username, group in failed_logins.groupby('username'):
#             group = group.sort_values('timestamp')
#             time_diff = group['timestamp'].max() - group['timestamp'].min()
            
#             if len(group) >= BRUTE_FORCE_THRESHOLD and time_diff <= BRUTE_FORCE_TIMEFRAME:
#                 # This is a brute-force attack
#                 confirmed_threats.append(group)

#         if not confirmed_threats:
#             return [], "Check complete. Statistical anomalies were found but did not meet threat criteria."

#         # Consolidate results and remove duplicates
#         final_threats_df = pd.concat(confirmed_threats).drop_duplicates(subset=['log_id']).sort_values('timestamp', ascending=False)

#         return final_threats_df, "Check complete."
    
    
    @staticmethod
    def simulate_user_connection(username, destination_ip, destination_port):
        """
        Simulates a user's network connection attempt and checks it against the firewall rules,
        including checks for temporary, expired rules.

        Returns:
            tuple: (is_allowed: bool, message: str)
        """
        user_data = execute_query("SELECT last_known_ip FROM Users WHERE username = %s", (username,), fetch='one')
        if not user_data or not user_data[0]:
            return (False, f"Connection FAILED: No source IP address is configured for user '{username}'.")
        
        source_ip = user_data[0]
        print(f"Simulating connection from {username} (IP: {source_ip}) to {destination_ip}:{destination_port}")

        rules_query = """
            SELECT rule_id, source_ip, destination_ip, port, action, is_temporary, expiry_timestamp 
            FROM FirewallRules
        """
        all_rules = execute_query(rules_query, fetch='all')
        if not all_rules:
            return (False, "Connection DENIED by default policy (No firewall rules exist).")

        for rule in all_rules:
            rule_id, r_src, r_dest, r_port, r_action, _, _ = rule
            
            source_match = (r_src == source_ip or r_src == '0.0.0.0/0')
            dest_match = (r_dest == destination_ip or r_dest == '0.0.0.0/0')
            port_match = (r_port == destination_port or r_port == 0)

            if source_match and dest_match and port_match and r_action == 'DENY':
                return (False, f"Connection DENIED by Firewall Rule ID: {rule_id}")

        for rule in all_rules:
            rule_id, r_src, r_dest, r_port, r_action, is_temporary, expiry_timestamp = rule

            source_match = (r_src == source_ip or r_src == '0.0.0.0/0')
            dest_match = (r_dest == destination_ip or r_dest == '0.0.0.0/0')
            port_match = (r_port == destination_port or r_port == 0)

            if source_match and dest_match and port_match and r_action == 'ALLOW':
                if is_temporary and expiry_timestamp and datetime.now() > expiry_timestamp:
                    print(f"DEBUG: Ignoring expired ALLOW rule ID: {rule_id}")
                    continue 
                return (True, f"Connection ALLOWED by Firewall Rule ID: {rule_id}")

       
        return (False, "Connection DENIED by default policy (No matching ALLOW rule found).")
