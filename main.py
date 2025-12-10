import getpass
from rich.console import Console
from rich.table import Table
import database
import auth
from managers import UserManager, ResourceManager, FirewallManager, LogManager, ComplaintManager, ReportManager
from datetime import datetime, timedelta


console = Console()
current_user = None

def print_title(title): console.print(f"\n[bold cyan]--- {title} ---[/bold cyan]")
def print_success(message): console.print(f"[bold green]✓ {message}[/bold green]")
def print_error(message): console.print(f"[bold red]✗ {message}[/bold red]")

def get_choice_from_list(prompt, options_list, allow_none=False):
    """
    Displays a numbered list of options and returns the selected string.
    Returns None if input is invalid or if allow_none is True and user enters nothing.
    """
    console.print(f"\n{prompt}")
    for i, option in enumerate(options_list, 1):
        console.print(f"{i}. {option}")
    
    prompt_text = "Select an option number"
    if allow_none:
        prompt_text += " (or press Enter to skip)"
    
    choice = input(f"{prompt_text}: ")

    if allow_none and choice == "":
        return None

    try:
        choice_index = int(choice) - 1
        if 0 <= choice_index < len(options_list):
            return options_list[choice_index]
        else:
            print_error("Invalid number selected.")
            return None
    except ValueError:
        print_error("Please enter a valid number.")
        return None

def handle_user_management():
    print_title("User Management")
    while True:
        console.print("\n1. Add User\n2. List Users\n3. Delete User\n4. Back to Main Menu")
        choice = input("Select an option: ")
        if choice == '1':
            while True:
                username = input("Enter new username: ")
                if not username or username[0].isdigit():
                    print_error("Username cannot be empty and must not start with a number. Please try again.")
                else:
                    break
            password = getpass.getpass("Enter new password (must be 8+ chars with upper, lower, number, and special char): ")
            
            roles = ['Admin', 'Resource Manager', 'Network Security Engineer', 'Support', 'User']
            role = get_choice_from_list("Select a Role for the new user:", roles)
            
            if not role:
                continue

            success, message = UserManager.add_user(username, password, role, current_user['username'])
            if success: print_success(message)
            else: print_error(message)
        elif choice == '2':
            users = UserManager.list_users()
            table = Table("ID", "Username", "Role", "User IP address", title="All Users")
            if users:
                for u in users:
                # 2. Add the IP data (u[3]) to the row. Handle NULL values.
                    ip_address = u[3] or "N/A" 
                    table.add_row(str(u[0]), u[1], u[2], ip_address)
                
            console.print(table)
        elif choice == '3':
            try:
                user_id_to_delete = int(input("Enter the User ID to delete: "))
            except ValueError:
                print_error("Invalid ID. Please enter a number.")
                continue

            result = UserManager.delete_user(user_id_to_delete, current_user['username'], confirmed=False)

            if result['status'] == 'error':
                print_error(result['message'])

            elif result['status'] == 'success':
                print_success(result['message'])

            elif result['status'] == 'confirmation_required':
                print_error(result['message'])
                
                table = Table("Resource ID", "Name", "Type", title="[bold yellow]Allocated Resources[/bold yellow]")
                for res in result['data']:
                    table.add_row(str(res[0]), res[1], res[2])
                console.print(table)
                
                confirm = input("Continuing will RELEASE these resources and permanently DELETE the user. Continue? [y/n]: ").lower()
                
                if confirm == 'y':
                    final_result = UserManager.delete_user(user_id_to_delete, current_user['username'], confirmed=True)
                    if final_result['status'] == 'success':
                        print_success(final_result['message'])
                    else:
                        print_error(final_result['message']) 
                else:
                    print("Deletion cancelled.")
            
        elif choice == '4': 
            break
        else:
            print_error("Invalid option.")

def handle_resource_management():
    print_title("Resource Management")
    while True:
        console.print("\n1. Add Resource\n2. List Resources\n3. Allocate Resource\n4. Release Resource\n5. Delete Resource\n6. Back to Main Menu")
        choice = input("Select an option: ")
        
        if choice == '1':
            resource_types = ['VM', 'Storage', 'Bandwidth']
            res_type = get_choice_from_list("Select a Resource Type or leave blank for back:", resource_types)

            if not res_type:
                continue

            name = input("Enter a unique name for this resource: ")
            
            details = None
            capacity = 0
            unit = "N/A"

            try:
                if res_type == 'VM':
                    cores = int(input("Enter CPU Cores: "))
                    ram = int(input("Enter RAM (in GB): "))
                    storage = int(input("Enter Storage (in GB): "))
                    details = f"Cores: {cores}, RAM: {ram}GB, Storage: {storage}GB"
                    capacity = cores
                    unit = 'Cores'
                
                elif res_type == 'Storage':
                    capacity = float(input("Capacity (in GB): "))
                    unit = 'GB'
                    details = None 

                elif res_type == 'Bandwidth':
                    capacity = float(input("Capacity (in Mbps): "))
                    unit = 'Mbps'
                    purpose = input("Enter Purpose (e.g., 'Guest Wi-Fi', 'Video Conferencing'): ")
                    details = f"Purpose: {purpose}"

                elif res_type == '':
                    continue

            except ValueError:
                print_error("Invalid number entered for specs. Please try again.")
                continue
            
            success, message = ResourceManager.add_resource(res_type, name, capacity, unit, details, current_user['username'])
            if success: print_success(message)
            else: print_error(message)

        elif choice == '2':
            resources = ResourceManager.list_resources('all')
            table = Table("ID", "Type", "Name", "Status", "Allocated To", "Details", title="All Resources")
            if resources:
                for res in resources:
                    table.add_row(
                        str(res[0]),     
                        res[1],         
                        res[2],         
                        res[5],         
                        res[6] or 'N/A',
                        res[7] or 'N/A' 
                    )
            console.print(table)

        elif choice == '3':
            res_id = input("Enter Resource ID to allocate: ")
            user_id = input("Enter User ID to allocate to: ")
            success, message = ResourceManager.allocate_resource(res_id, user_id, current_user['username'])
            if success: print_success(message)
            else: print_error(message)

        elif choice == '4':
            res_id = input("Enter Resource ID to release: ")
            success, message = ResourceManager.release_resource(res_id, current_user['username'])
            if success: print_success(message)
            else: print_error(message)

        elif choice == '5':
            res_id = input("Enter Resource ID to delete: ")
            confirm = input(f"Are you sure you want to permanently delete Resource ID {res_id}? [y/n]: ").lower()
            if confirm == 'y':
                success, message = ResourceManager.delete_resource(res_id, current_user['username'])
                if success: print_success(message)
                else: print_error(message)
            else:
                print("Deletion cancelled.")
        
        elif choice == '6':
            break
        else:
            print_error("Invalid option.")

def handle_complaint_management():
    print_title("Complaint Handling")
    if current_user['role'] in ['Admin', 'Support']:
        console.print("1. View All Complaints\n2. Update Complaint Status")
    elif current_user['role'] == 'User':
        console.print("1. Log a New Complaint\n2. View My Complaints")

    choice = input("Select an option (or press Enter to go back): ")
    if current_user['role'] == 'User':
        if choice == '1':
            issue = input("Describe your issue in detail: ")
            res_id = input("Is this related to a specific Resource ID? (Enter ID or leave blank): ")
            res_id = res_id if res_id.isdigit() else None
            success, message = ComplaintManager.log_complaint(current_user['user_id'], issue, res_id)
            if success: print_success(message)
            else: print_error(message)
        elif choice == '2':
            complaints = ComplaintManager.view_complaints()
            my_complaints = [c for c in complaints if c[1] == current_user['username']]
            table = Table("ID", "Issue", "Status", "Date", title="My Complaints")
            if my_complaints: [table.add_row(str(c[0]), c[2], c[3], str(c[4])) for c in my_complaints]
            console.print(table)
    elif current_user['role'] in ['Admin', 'Support']:
        if choice == '1':
            statuses = ['Pending', 'In Progress', 'Resolved']
            status_filter = get_choice_from_list("Filter by status:", statuses, allow_none=True)
            
            console.print(f"\nDisplaying complaints (Filter: {status_filter or 'All'})...")
            complaints = ComplaintManager.view_complaints(status_filter)
            table = Table("ID", "Reported By", "Issue", "Status", "Date", "Assigned To", title="All Complaints")
            if complaints: [table.add_row(str(c[0]), c[1], c[2], c[3], str(c[4]), c[5] or 'N/A') for c in complaints]
            console.print(table)
        elif choice == '2':
            comp_id = input("Enter Complaint ID to update: ")
            status = input("Enter new status (In Progress/Resolved): ").title()
            notes = input("Add resolution/update notes: ")
            success, message = ComplaintManager.update_complaint(comp_id, status, notes, current_user['user_id'])
            if success: print_success(message)
            else: print_error(message)

def handle_firewall_management():
    print_title("Firewall Management")
    while True:
        console.print("\n1. Add Rule\n2. List Rules\n3. Delete Rule\n4. Back to Main Menu")
        choice = input("Select an option: ")
        
        if choice == '1':
            src_ip = input("Source IP: ")
            dest_ip = input("Destination IP: ")
            port = int(input("Port: "))
            action = input("Action (ALLOW/DENY): ").upper()
            
            is_temporary = False
            expiry_timestamp = None
            
            if action == 'ALLOW':
                temp_choice = input("Is this a temporary rule? [y/n]: ").lower()
                if temp_choice == 'y':
                    is_temporary = True
                    try:
                        hours = int(input("For how many hours should this rule be active? "))
                        expiry_timestamp = datetime.now() + timedelta(hours=hours)
                    except ValueError:
                        print_error("Invalid number of hours.")
                        continue

            success, msg = FirewallManager.add_rule(
                src_ip, dest_ip, port, action, 
                current_user['username'], is_temporary, expiry_timestamp
            )
            if success: print_success(msg)
            else: print_error(msg)

        elif choice == '2':
            rules = FirewallManager.list_rules()
            table = Table("ID", "Source IP", "Destination IP", "Port", "Action", "Type", "Expires At", title="Firewall Rules")
            if rules:
                for rule in rules:
                    rule_id, src_ip, dest_ip, port, action, is_temp, expiry = rule
                    rule_type = "Temporary" if is_temp else "Permanent"
                    expires_at_str = "N/A"
                    if is_temp and expiry:
                        if datetime.now() > expiry:
                            expires_at_str = f"[bold red]{expiry} (Expired)[/bold red]"
                        else:
                            expires_at_str = f"[bold green]{expiry}[/bold green]"
                    action_color = "green" if action == 'ALLOW' else "red"
                    table.add_row(str(rule_id), src_ip, dest_ip, str(port), f"[{action_color}]{action}[/{action_color}]", rule_type, expires_at_str)
            console.print(table)
            
        elif choice == '3':
            try:
                rule_id_to_delete = int(input("Enter the Firewall Rule ID to delete: "))
            except ValueError:
                print_error("Invalid ID. Please enter a number.")
                continue
            
            confirm = input(f"Are you sure you want to permanently delete Rule ID {rule_id_to_delete}? [y/n]: ").lower()
            if confirm == 'y':
                success, message = FirewallManager.delete_rule(rule_id_to_delete, current_user['username'])
                if success:
                    print_success(message)
                else:
                    print_error(message)
            else:
                print("Deletion cancelled.")
        
        elif choice == '4': 
            break
        else:
            print_error("Invalid option.")

def handle_reporting():
    print_title("System Reports")
    console.print("1. Resource Utilization Report\n2. Complaint Summary Report")
    choice = input("Select a report to generate: ")
    if choice == '1':
        data = ReportManager.generate_resource_utilization()
        table = Table("Resource Type", "Status", "Count", title="Resource Utilization")
        if data: [table.add_row(d[0], d[1], str(d[2])) for d in data]
        console.print(table)
    elif choice == '2':
        data = ReportManager.generate_complaint_summary()
        table = Table("Complaint Status", "Count", title="Complaint Summary")
        if data: [table.add_row(d[0], str(d[1])) for d in data]
        console.print(table)

def handle_change_password():
    print_title("Change Your Password")
    current_password = getpass.getpass("Enter your CURRENT password: ")
    new_password = getpass.getpass("Enter your NEW password: ")
    confirm_password = getpass.getpass("Confirm your NEW password: ")
    if new_password != confirm_password:
        print_error("New passwords do not match. Please try again.")
        return
    success, message = UserManager.change_password(current_user['user_id'], current_password, new_password, current_user['username'])
    if success:
        print_success(message)
    else:
        print_error(message)

def handle_view_logs():
    print_title("System Logs")
    logs = LogManager.view_logs()
    table = Table("ID", "Timestamp", "User", "Action", "Severity", title="System Activity Logs")
    if logs:
        for log in logs:
            color = {"INFO": "blue", "WARN": "yellow", "CRITICAL": "bold red"}.get(log[4], "white")
            table.add_row(str(log[0]), str(log[1]), log[2], log[3], f"[{color}]{log[4]}[/{color}]")
    console.print(table)

# def handle_anomaly_check():
#     print_title("Anomaly Detection in System Logs")
#     console.print("Analyzing recent system activity...")
    
#     anomalies, message = SecurityManager.check_log_anomalies()
    
#     if anomalies is None: # This means the model file was not found
#         print_error(message)
#         return

#     print_success(message)
    
#     if not anomalies.empty:
#         print_error(f"Found {len(anomalies)} potential anomalies!")
#         table = Table("Log ID", "Timestamp", "User", "Action", "Severity", title="[bold red]Anomalous Activity[/bold red]")
#         for index, row in anomalies.iterrows():
#             table.add_row(str(row['log_id']), str(row['timestamp']), row['username'], row['action'], row['severity'])
#         console.print(table)
#     else:
#         print_success("No anomalous activity detected in recent logs.")


def handle_connection_test():
    print_title("Network Connection Tester")
    dest_ip = input("Enter the Destination IP you want to connect to: ")
    try:
        dest_port = int(input("Enter the Destination Port: "))
    except ValueError:
        print_error("Invalid Port. Please enter a number.")
        return

    is_allowed, message = SecurityManager.simulate_user_connection(
        current_user['username'], 
        dest_ip, 
        dest_port
    )

    if is_allowed:
        print_success(message)
    else:
        print_error(message)


def main_menu():
    global current_user
    role_menus = {
        'Admin': [
            ("User Management", handle_user_management),
            ("Resource Management", handle_resource_management),
            ("Firewall Management", handle_firewall_management),
            ("Complaint Management", handle_complaint_management),
            ("Reporting", handle_reporting),
            ("View Logs", handle_view_logs),
            ("Change Password", handle_change_password),

        ],
        'Resource Manager': [
            ("Resource Management", handle_resource_management),
            ("View Logs", handle_view_logs),
            ("Change Password", handle_change_password)
        ],
        'Network Security Engineer': [
            ("Firewall Management", handle_firewall_management),
            ("View Logs", handle_view_logs),
            ("Change Password", handle_change_password)
        ],
        'Support': [
            ("Complaint Management", handle_complaint_management),
            ("Change Password", handle_change_password)
        ],
        'User': [
            ("Complaint Management", handle_complaint_management),
            ("Change Password", handle_change_password),
            ("Test Network Connection", handle_connection_test) # ADDED

        ]
    }
    while current_user:
        print_title(f"Main Menu ({current_user['username']} - {current_user['role']})")
        menu_items = role_menus.get(current_user['role'], [])
        for i, (title, _) in enumerate(menu_items, 1): console.print(f"{i}. {title}")
        console.print(f"{len(menu_items) + 1}. Logout")
        choice = input("Select an option: ")
        try:
            choice_index = int(choice) - 1
            if 0 <= choice_index < len(menu_items):
                menu_items[choice_index][1]()
            elif choice_index == len(menu_items):
                LogManager.add_log(current_user['username'], "User logged out")
                current_user = None
                print_success("You have been logged out.")
                break
            else:
                print_error("Invalid option.")
        except (ValueError, IndexError):
            print_error("Invalid selection.")


def main():
    global current_user
    database.setup_database()
    while True:
        if not current_user:
            print_title("Network Security & Resource Allocation System")
            console.print("1. Login\n2. Exit")
            choice = input("Select an option: ")
            if choice == '1':
                username = input("Username: ")
                password = getpass.getpass("Password: ")
                user_info = auth.login(username, password)
                if user_info:
                    current_user = user_info
                    print_success(f"Welcome, {current_user['username']}!")
                    LogManager.add_log(current_user['username'], "User logged out")
                    main_menu()
                else:
                    print_error("Invalid username or password.")
                    LogManager.add_log(username, "Failed login attempt", severity='CRITICAL')
            elif choice == '2':
                console.print("[bold yellow]Exiting system.[/bold yellow]")
                break
        else:
            main_menu()

if __name__ == '__main__':
    main()