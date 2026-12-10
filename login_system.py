"""
Role-Based Login System
A demonstration of object-oriented authentication, role checking,
login auditing, and an administrator login report.

Run:
    python login_system.py

Demo accounts:
    Administrator: admin / Admin@123
    Employee:      employee / Employee@123

This is an educational demonstration. In a real system, user accounts,
password hashes, and audit logs should be stored securely in a database,
and additional protections (HTTPS, MFA, secure secret management, etc.)
should be implemented.
"""

import csv
import hashlib
import hmac
import os
from datetime import datetime
from pathlib import Path


LOG_FILE = Path("login_audit_log.csv")
MAX_FAILED_ATTEMPTS = 3


class User:
    """Base class for all system users."""

    def __init__(self, username, password_hash, salt):
        self.username = username
        self.password_hash = password_hash
        self.salt = salt

    def verify_password(self, password):
        """Compare a supplied password with the stored password hash."""
        candidate_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.salt,
            200_000
        )
        return hmac.compare_digest(candidate_hash, self.password_hash)

    def display_dashboard(self):
        raise NotImplementedError("A user type must provide a dashboard.")


class Employee(User):
    """Employee user with access to the employee dashboard."""

    def display_dashboard(self):
        print("\n========== EMPLOYEE DASHBOARD ==========")
        print(f"Welcome, {self.username}!")
        print("You are logged in as an EMPLOYEE.")
        print("Available option: View your employee dashboard.")
        print("========================================")


class Administrator(User):
    """Administrator user with access to the administrator dashboard."""

    def display_dashboard(self):
        print("\n======= ADMINISTRATOR DASHBOARD =======")
        print(f"Welcome, {self.username}!")
        print("You are logged in as an ADMINISTRATOR.")
        print("Available options:")
        print("1. View login audit report")
        print("2. Log out")
        print("=======================================")


class AuditLogger:
    """Records successful and unsuccessful login attempts in a CSV file."""

    HEADERS = ["timestamp", "username", "result", "role"]

    def __init__(self, file_path=LOG_FILE):
        self.file_path = Path(file_path)
        self._create_file_if_needed()

    def _create_file_if_needed(self):
        if not self.file_path.exists():
            with self.file_path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.writer(file)
                writer.writerow(self.HEADERS)

    def record_attempt(self, username, result, role="Unknown"):
        with self.file_path.open("a", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([
                datetime.now().astimezone().isoformat(timespec="seconds"),
                username,
                result,
                role
            ])

    def display_report(self):
        """Display all recorded login attempts and a short summary."""
        self._create_file_if_needed()

        print("\n============= LOGIN AUDIT REPORT =============")
        try:
            with self.file_path.open("r", newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))
        except OSError as error:
            print(f"Could not read the audit log: {error}")
            return

        if not rows:
            print("No login attempts have been recorded.")
            return

        print(f"{'Timestamp':25} {'Username':18} {'Result':12} {'Role'}")
        print("-" * 75)
        for row in rows:
            print(
                f"{row['timestamp'][:25]:25} "
                f"{row['username'][:18]:18} "
                f"{row['result'][:12]:12} "
                f"{row['role']}"
            )

        successful = sum(row["result"] == "SUCCESS" for row in rows)
        failed = sum(row["result"] == "FAILED" for row in rows)
        print("-" * 75)
        print(f"Total attempts: {len(rows)}")
        print(f"Successful logins: {successful}")
        print(f"Failed logins: {failed}")
        print("===============================================")


class AuthenticationService:
    """Authenticates users and applies a temporary in-memory lockout."""

    def __init__(self, users, audit_logger):
        self.users = {user.username: user for user in users}
        self.audit_logger = audit_logger
        self.failed_attempts = {}

    def login(self, username, password):
        username = username.strip()

        if self.failed_attempts.get(username, 0) >= MAX_FAILED_ATTEMPTS:
            print("This username is temporarily locked after 3 failed attempts.")
            self.audit_logger.record_attempt(username, "LOCKED")
            return None

        user = self.users.get(username)

        if user is not None and user.verify_password(password):
            self.failed_attempts[username] = 0
            role = type(user).__name__
            self.audit_logger.record_attempt(username, "SUCCESS", role)
            print("\nLogin successful.")
            return user

        self.failed_attempts[username] = self.failed_attempts.get(username, 0) + 1
        self.audit_logger.record_attempt(username, "FAILED")
        remaining = MAX_FAILED_ATTEMPTS - self.failed_attempts[username]
        print("Incorrect username or password.")
        if remaining > 0:
            print(f"Attempts remaining before lockout: {remaining}")
        else:
            print("The username is now temporarily locked.")
        return None


def create_password_credentials(password):
    """Create a salted PBKDF2 password hash for the demo accounts."""
    salt = os.urandom(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200_000
    )
    return password_hash, salt


def create_demo_users():
    """Create demonstration accounts. Replace these in a real application."""
    admin_hash, admin_salt = create_password_credentials("Admin@123")
    employee_hash, employee_salt = create_password_credentials("Employee@123")

    return [
        Administrator("admin", admin_hash, admin_salt),
        Employee("employee", employee_hash, employee_salt)
    ]


def run_application():
    audit_logger = AuditLogger()
    authentication = AuthenticationService(create_demo_users(), audit_logger)

    print("========================================")
    print("       SECURE LOGIN DEMONSTRATION")
    print("========================================")
    print("Demo administrator: admin / Admin@123")
    print("Demo employee:      employee / Employee@123")

    while True:
        print("\n1. Log in")
        print("2. Exit")
        choice = input("Select an option: ").strip()

        if choice == "2":
            print("Thank you. The application has closed.")
            break

        if choice != "1":
            print("Invalid option. Please select 1 or 2.")
            continue

        username = input("Username: ").strip()
        password = input("Password: ")

        logged_in_user = authentication.login(username, password)

        if logged_in_user is None:
            continue

        # Role checking: each user sees only the dashboard for their role.
        if isinstance(logged_in_user, Administrator):
            while True:
                logged_in_user.display_dashboard()
                admin_choice = input("Select an option: ").strip()

                if admin_choice == "1":
                    audit_logger.display_report()
                elif admin_choice == "2":
                    print("Administrator logged out.")
                    break
                else:
                    print("Invalid option. Please select 1 or 2.")

        elif isinstance(logged_in_user, Employee):
            logged_in_user.display_dashboard()
            input("\nPress Enter to log out...")
            print("Employee logged out.")

        else:
            print("Access denied: unrecognised user role.")


if __name__ == "__main__":
    run_application()
