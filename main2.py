# main.py
import getpass
import os
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.rule import Rule
from datetime import datetime, timedelta
import database
import auth
from managers import UserManager, ResourceManager, FirewallManager, LogManager, ComplaintManager, ReportManager, SecurityManager

console = Console()
current_user = None


def print_title(title): console.print(f"\n[bold cyan]--- {title} ---[/bold cyan]")
def print_success(message): console.print(f"[bold green]✓ {message}[/bold green]")
def print_error(message): console.print(f"[bold red]✗ {message}[/bold red]")

# --- UI Helper Functions ---
def clear_screen():
    """Clears the console screen."""
    os.system('cls' if os.name == 'nt' else 'clear')

def display_header(title):
    """Clears the screen and displays a structured header."""
    clear_screen()
    header_text = "Network Security & Resource Allocation System"
    if current_user:
        header_text += f"\nLogged in as: [bold yellow]{current_user['username']} ({current_user['role']})[/bold yellow]"
    
    console.print(Panel(header_text, style="bold blue", expand=False))
    console.print(Rule(f"[bold]{title}[/bold]"))

def press_enter_to_continue():
    """Pauses the script until the user presses Enter."""
    console.print("\n[dim]Press Enter to continue...[/dim]", end="")
    input()

def get_choice_from_list(prompt, options_list, allow_none=False):
    """Displays a numbered list and returns the selected string."""
    console.print(f"\n{prompt}")
    for i, option in enumerate(options_list, 1):
        console.print(f"{i}. {option}")
    prompt_text = "Select an option number" + (" (or press Enter to skip)" if allow_none else "")
    choice = input(f"{prompt_text}: ")
    if allow_none and choice == "": return None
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

# --- Menu Handlers ---
def handle_user_management():
    while True:
        display_header("User Management")
        console.print("1. Add User\n2. List Users\n3. Delete User\n4. Back to Main Menu")
        choice = input("Select an option: ")
        if choice == '1':
            display_header("Add New User")
            while True:
                username = input("Enter new username: ")
                if not username or username[0].isdigit():
                    print_error("Username cannot be empty and must not start with a number. Please try again.")
                else: break
            while True:
                password = getpass.getpass("Enter new password: ")
                is_valid, message = auth.is_password_complex(password)
                if not is_valid:
                    print_error(message + " Please try again.")
                else: break
            roles = ['Admin', 'Resource Manager', 'Network Security Engineer', 'Support', 'User']
            role = get_choice_from_list("Select a Role for the new user:", roles)
            if not role: continue
            success, message = UserManager.add_user(username, password, role, current_user['username'])
            if success: print_success(message)
            else: print_error(message)
            press_enter_to_continue()
        elif choice == '2':
            display_header("List All Users")
            users = UserManager.list_users()
            table = Table("ID", "Username", "Role", "Last Known IP", title="All Users")
            if users: [table.add_row(str(u[0]), u[1], u[2], u[3] or "N/A") for u in users]
            console.print(table)
            press_enter_to_continue()
        elif choice == '3':
            display_header("Delete User")
            try:
                user_id_to_delete = int(input("Enter User ID to delete: "))
            except ValueError:
                print_error("Invalid ID."); press_enter_to_continue(); continue
            result = UserManager.delete_user(user_id_to_delete, current_user['username'])
            if result['status'] == 'confirmation_required':
                print_error(result['message'])
                table = Table("Resource ID", "Name", "Type", title="[bold yellow]Allocated Resources[/bold yellow]")
                if result['data']: [table.add_row(str(res[0]), res[1], res[2]) for res in result['data']]
                console.print(table)
                confirm = input("Continuing will RELEASE these resources and DELETE the user. Continue? [y/n]: ").lower()
                if confirm == 'y':
                    final_result = UserManager.delete_user(user_id_to_delete, current_user['username'], confirmed=True)
                    if final_result['status'] == 'success': print_success(final_result['message'])
                    else: print_error(final_result['message'])
                else: console.print("Deletion cancelled.")
            elif result['status'] == 'success': print_success(result['message'])
            else: print_error(result['message'])
            press_enter_to_continue()
        elif choice == '4': break
        else: print_error("Invalid option."); press_enter_to_continue()

def handle_resource_management():
    while True:
        display_header("Resource Management")
        console.print("1. Add Resource\n2. List Resources\n3. Allocate Resource\n4. Release Resource\n5. Delete Resource\n6. Back to Main Menu")
        choice = input("Select an option: ")
        if choice == '1':
            display_header("Add New Resource")
            resource_types = ['VM', 'Storage', 'Bandwidth']
            res_type = get_choice_from_list("Select a Resource Type:", resource_types)
            if not res_type: continue
            name = input("Enter a unique name for this resource: ")
            details, capacity, unit = None, 0, "N/A"
            try:
                if res_type == 'VM':
                    cores, ram, storage = int(input("Enter CPU Cores: ")), int(input("Enter RAM (GB): ")), int(input("Enter Storage (GB): "))
                    details, capacity, unit = f"Cores: {cores}, RAM: {ram}GB, Storage: {storage}GB", cores, 'Cores'
                elif res_type == 'Storage':
                    capacity, unit = float(input("Capacity (in GB): ")), 'GB'
                elif res_type == 'Bandwidth':
                    capacity, unit = float(input("Capacity (in Mbps): ")), 'Mbps'
                    details = f"Purpose: {input('Enter Purpose: ')}"
            except ValueError:
                print_error("Invalid number for specs."); press_enter_to_continue(); continue
            success, message = ResourceManager.add_resource(res_type, name, capacity, unit, details, current_user['username'])
            if success: print_success(message)
            else: print_error(message)
            press_enter_to_continue()
        elif choice == '2':
            display_header("List All Resources")
            resources = ResourceManager.list_resources('all')
            table = Table("ID", "Type", "Name", "Status", "Allocated To", "Details", title="All Resources")
            if resources: [table.add_row(str(r[0]), r[1], r[2], r[5], r[6] or 'N/A', r[7] or 'N/A') for r in resources]
            console.print(table)
            press_enter_to_continue()
        elif choice in ['3', '4', '5']:
            action_word = {"3": "allocate", "4": "release", "5": "delete"}[choice]
            display_header(f"{action_word.capitalize()} Resource")
            res_id = input(f"Enter Resource ID to {action_word}: ")
            message, success = "", False
            if choice == '3':
                user_id = input("Enter User ID to allocate to: ")
                success, message = ResourceManager.allocate_resource(res_id, user_id, current_user['username'])
            elif choice == '4':
                success, message = ResourceManager.release_resource(res_id, current_user['username'])
            elif choice == '5':
                confirm = input(f"Are you sure you want to permanently delete Resource ID {res_id}? [y/n]: ").lower()
                if confirm == 'y': success, message = ResourceManager.delete_resource(res_id, current_user['username'])
                else: success, message = True, "Deletion cancelled."
            if success: print_success(message)
            else: print_error(message)
            press_enter_to_continue()
        elif choice == '6': break
        else: print_error("Invalid option."); press_enter_to_continue()

def handle_firewall_management():
    while True:
        display_header("Firewall Management")
        console.print("1. Add Rule\n2. List Rules\n3. Delete Rule\n4. Back to Main Menu")
        choice = input("Select an option: ")
        if choice == '1':
            display_header("Add Firewall Rule")
            src_ip, dest_ip = input("Source IP: "), input("Destination IP: ")
            try: port = int(input("Port: "))
            except ValueError: print_error("Invalid Port."); press_enter_to_continue(); continue
            action = get_choice_from_list("Select Action:", ['ALLOW', 'DENY'])
            if not action: continue
            is_temporary, expiry_timestamp = False, None
            if action == 'ALLOW':
                if input("Is this a temporary rule? [y/n]: ").lower() == 'y':
                    is_temporary = True
                    try:
                        hours = int(input("For how many hours should this rule be active? "))
                        expiry_timestamp = datetime.now() + timedelta(hours=hours)
                    except ValueError: print_error("Invalid number of hours."); continue
            success, msg = FirewallManager.add_rule(src_ip, dest_ip, port, action, current_user['username'], is_temporary, expiry_timestamp)
            if success: print_success(msg)
            else: print_error(msg)
            press_enter_to_continue()
        elif choice == '2':
            display_header("List Firewall Rules")
            rules = FirewallManager.list_rules()
            table = Table("ID", "Source IP", "Destination IP", "Port", "Action", "Type", "Expires At", title="Firewall Rules")
            if rules:
                for rule in rules:
                    rule_id, src_ip, dest_ip, port, action, is_temp, expiry = rule
                    rule_type, expires_at_str = ("Temporary", "N/A") if is_temp else ("Permanent", "N/A")
                    if is_temp and expiry:
                        expires_at_str = f"[bold green]{expiry}[/bold green]"
                        if datetime.now() > expiry: expires_at_str = f"[bold red]{expiry} (Expired)[/bold red]"
                    action_color = "green" if action == 'ALLOW' else "red"
                    table.add_row(str(rule_id), src_ip, dest_ip, str(port), f"[{action_color}]{action}[/{action_color}]", rule_type, expires_at_str)
            console.print(table)
            press_enter_to_continue()
        elif choice == '3':
            display_header("Delete Firewall Rule")
            try: rule_id = int(input("Enter Firewall Rule ID to delete: "))
            except ValueError: print_error("Invalid ID."); press_enter_to_continue(); continue
            if input(f"Are you sure you want to delete Rule ID {rule_id}? [y/n]: ").lower() == 'y':
                success, message = FirewallManager.delete_rule(rule_id, current_user['username'])
                if success: print_success(message)
                else: print_error(message)
            else: console.print("Deletion cancelled.")
            press_enter_to_continue()
        elif choice == '4': break
        else: print_error("Invalid option."); press_enter_to_continue()


def handle_complaint_management():
    while True:
        display_header("Complaint Handling")
        
        # Role-specific menus
        if current_user['role'] in ['Admin', 'Support']:
            console.print("1. View All Complaints\n2. Update Complaint Status\n3. Back to Main Menu")
        elif current_user['role'] == 'User':
            console.print("1. Log a New Complaint\n2. View My Complaints\n3. Back to Main Menu")
        
        choice = input("Select an option: ")

        # --- User-specific actions ---
        if current_user['role'] == 'User':
            if choice == '1':
                display_header("Log a New Complaint")
                issue = input("Describe your issue in detail: ")
                res_id = input("Is this related to a specific Resource ID? (Enter ID or leave blank): ")
                res_id = res_id if res_id.isdigit() else None
                success, message = ComplaintManager.log_complaint(current_user['user_id'], issue, res_id)
                if success: print_success(message)
                else: print_error(message)
                press_enter_to_continue()
            elif choice == '2':
                display_header("My Submitted Complaints")
                complaints = ComplaintManager.view_complaints()
                if complaints:
                    my_complaints = [c for c in complaints if c[1] == current_user['username']]
                    table = Table("ID", "Issue", "Status", "Date", "Assigned To", title="My Complaints")
                    if my_complaints: [table.add_row(str(c[0]), c[2], c[3], str(c[4]), c[5] or 'N/A') for c in my_complaints]
                    console.print(table)
                else:
                    print_success("No complaints found.")
                press_enter_to_continue()
            elif choice == '3': break
            else: print_error("Invalid option."); press_enter_to_continue()
        
        # --- Admin/Support-specific actions ---
        elif current_user['role'] in ['Admin', 'Support']:
            if choice == '1':
                display_header("View All Complaints")
                statuses = ['Pending', 'In Progress', 'Resolved']
                status_filter = get_choice_from_list("Filter by status:", statuses, allow_none=True)
                console.print(f"\nDisplaying complaints (Filter: {status_filter or 'All'})...")
                complaints = ComplaintManager.view_complaints(status_filter)
                table = Table("ID", "Reported By", "Issue", "Status", "Date", "Assigned To", title="All Complaints")
                if complaints: [table.add_row(str(c[0]), c[1], c[2], c[3], str(c[4]), c[5] or 'N/A') for c in complaints]
                console.print(table)
                press_enter_to_continue()
            elif choice == '2':
                display_header("Update Complaint Status")
                try:
                    comp_id = int(input("Enter Complaint ID to update: "))
                    statuses = ['In Progress', 'Resolved']
                    status = get_choice_from_list("Select new status:", statuses)
                    if not status: continue
                    notes = input("Add resolution/update notes: ")
                    success, message = ComplaintManager.update_complaint(comp_id, status, notes, current_user['user_id'])
                    if success: print_success(message)
                    else: print_error(message)
                except ValueError:
                    print_error("Invalid ID entered.")
                press_enter_to_continue()
            elif choice == '3': break
            else: print_error("Invalid option."); press_enter_to_continue()

def handle_reporting():
    while True:
        display_header("System Reports")
        console.print("1. Resource Utilization Report\n2. Complaint Summary Report\n3. Back to Main Menu")
        choice = input("Select a report to generate: ")
        if choice == '1':
            display_header("Resource Utilization Report")
            data = ReportManager.generate_resource_utilization()
            table = Table("Resource Type", "Status", "Count", title="Resource Utilization")
            if data: [table.add_row(d[0], d[1], str(d[2])) for d in data]
            console.print(table)
            press_enter_to_continue()
        elif choice == '2':
            display_header("Complaint Summary Report")
            data = ReportManager.generate_complaint_summary()
            table = Table("Complaint Status", "Count", title="Complaint Summary")
            if data: [table.add_row(d[0], str(d[1])) for d in data]
            console.print(table)
            press_enter_to_continue()
        elif choice == '3':
            break
        else:
            print_error("Invalid option."); press_enter_to_continue()
def handle_change_password():
    display_header("Change Your Password")
    current_password = getpass.getpass("Enter your CURRENT password: ")
    new_password = getpass.getpass("Enter your NEW password: ")
    confirm_password = getpass.getpass("Confirm your NEW password: ")
    if new_password != confirm_password:
        print_error("New passwords do not match. Please try again.")
    else:
        success, message = UserManager.change_password(
            current_user['user_id'], current_password, new_password, current_user['username']
        )
        if success: print_success(message)
        else: print_error(message)
    press_enter_to_continue()


def handle_view_logs():
    display_header("System Logs")
    logs = LogManager.view_logs()
    table = Table("ID", "Timestamp", "User", "Action", "Severity", title="System Activity Logs")
    if logs:
        for log in logs:
            color = {"INFO": "blue", "WARN": "yellow", "CRITICAL": "bold red"}.get(log[4], "white")
            table.add_row(str(log[0]), str(log[1]), log[2], log[3], f"[{color}]{log[4]}[/{color}]")
    console.print(table)
    press_enter_to_continue()

def handle_connection_test():
    display_header("Network Connection Tester")
    dest_ip = input("Enter the Destination IP you want to connect to: ")
    try:
        dest_port = int(input("Enter the Destination Port: "))
    except ValueError:
        print_error("Invalid Port. Please enter a number.")
        press_enter_to_continue()
        return

    is_allowed, message = SecurityManager.simulate_user_connection(
        current_user['username'], dest_ip, dest_port
    )
    if is_allowed: print_success(message)
    else: print_error(message)
    press_enter_to_continue()


def main_menu():
    role_menus = {
        'Admin': [("User Management", handle_user_management), ("Resource Management", handle_resource_management), ("Firewall Management", handle_firewall_management), ("Complaint Management", handle_complaint_management), ("Reporting", handle_reporting), ("View Logs", handle_view_logs), ("Change Password", handle_change_password)],
        'Resource Manager': [("Resource Management", handle_resource_management), ("View Logs", handle_view_logs), ("Change Password", handle_change_password)],
        'Network Security Engineer': [("Firewall Management", handle_firewall_management), ("View Logs", handle_view_logs), ("Change Password", handle_change_password)],
        'Support': [("Complaint Management", handle_complaint_management), ("Change Password", handle_change_password)],
        'User': [("Complaint Management", handle_complaint_management), ("Change Password", handle_change_password), ("Test Network Connection", handle_connection_test)]
    }
    while current_user:
        display_header("Main Menu")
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
                global current_user
                current_user = None
                print_success("You have been logged out.")
                press_enter_to_continue()
            else:
                print_error("Invalid option."); press_enter_to_continue()
        except (ValueError, IndexError):
            print_error("Invalid selection."); press_enter_to_continue()

def main():
    database.setup_database()
    while True:
        if not current_user:
            display_header("Login")
            console.print("1. Login\n2. Exit")
            choice = input("Select an option: ")
            if choice == '1':
                username = input("Username: ")
                password = getpass.getpass("Password: ")
                user_info = auth.login(username, password)
                if user_info:
                    global current_user
                    current_user = user_info
                    LogManager.add_log(current_user['username'], "User logged in")
                else:
                    print_error("Invalid username or password.")
                    LogManager.add_log(username, "Failed login attempt", severity='CRITICAL')
                    press_enter_to_continue()
            elif choice == '2':
                clear_screen()
                console.print(Panel("[bold yellow]Exiting system. Goodbye![/bold yellow]"))
                break
        else:
            main_menu()

if __name__ == '__main__':
    main()