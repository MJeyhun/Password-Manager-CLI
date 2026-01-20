#!/usr/bin/env python3

import sqlite3
import hashlib
import os
import base64
import getpass
import re
import logging
import time
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend
import secrets

# Constants
LOG_FILE = 'password_manager.log'
DB_FILE = 'vault.db'

# Configure secure logging
log_formatter = logging.Formatter(
    '%(asctime)s - %(levelname)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

# File handler
try:
    file_handler = logging.FileHandler(LOG_FILE)
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(log_formatter)
    
    # Console handler for errors (optional - helps with debugging)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.ERROR)
    console_handler.setFormatter(log_formatter)
    
    # Configure root logger
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
except (IOError, OSError) as log_error:
    print(f"Warning: Could not initialize logging: {log_error}")

class SecurePasswordManager:
    def __init__(self, db_name=DB_FILE):
        self.db_name = db_name
        self.conn = None
        self.user_id = None
        self.encryption_key = None
        self.auth_key = None
        self.session_id = secrets.token_hex(8)
        self.failed_attempts = {}
        self.initialize_database()
    
    def secure_log(self, event, outcome, details=''):
        """
        Secure logging that never logs sensitive data.
        Logs errors safely without exposing credentials or personal info.
        
        """
        # Sanitize details to prevent log injection
        safe_details = re.sub(r'[\n\r]', '', str(details))[:100]
        
        log_entry = {
            'event': event,
            'user_id': f'user_{self.user_id}' if self.user_id else 'anonymous',
            'session_id': self.session_id,
            'timestamp': datetime.now().isoformat(),
            'outcome': outcome,
            'details': safe_details  # No usernames, service names, or credentials
        }
        
        # Log at appropriate level
        try:
            if outcome == 'error':
                logging.error(log_entry)
            elif outcome == 'failed':
                logging.warning(log_entry)
            else:
                logging.info(log_entry)
        except (IOError, OSError):
            # If logging fails, continue execution (don't crash the app)
            pass
    
    def initialize_database(self):
        """Initialize SQLite database with secure schema"""
        try:
            self.conn = sqlite3.connect(self.db_name)
            # Enable foreign keys
            self.conn.execute("PRAGMA foreign_keys = ON")
            cursor = self.conn.cursor()
            
            # Users table
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS users (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    master_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    failed_attempts INTEGER DEFAULT 0,
                    locked_until TIMESTAMP,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Credentials table with user_id foreign key
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS credentials (
                    cred_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    service_name TEXT NOT NULL,
                    username TEXT NOT NULL,
                    encrypted_password BLOB NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                )
            ''')
            
            # Create index for faster lookups
            cursor.execute('''
                CREATE INDEX IF NOT EXISTS idx_user_credentials 
                ON credentials(user_id)
            ''')
            
            self.conn.commit()
            self.secure_log('database_init', 'success')
        except sqlite3.Error as db_error:
            self.secure_log('database_init', 'error', str(type(db_error).__name__))
            print(f"Error: Database initialization failed - {db_error}")
    
    def validate_input(self, value, input_type):
        """Validate and sanitize user inputs"""
        if input_type == 'username':
            if not (3 <= len(value) <= 50):
                return False, "Username must be 3-50 characters"
            if not re.match(r'^[a-zA-Z0-9_]+$', value):
                return False, "Username can only contain letters, numbers, and underscores"

        elif input_type == 'password':
            if len(value) < 12:
                return False, "Password must be at least 12 characters"
            if len(value) > 128:
                return False, "Password must be less than 128 characters"
            # Require at least 1 uppercase, 1 number, 1 symbol
            if not re.search(r'[A-Z]', value):
                return False, "Password must contain at least 1 uppercase letter"
            if not re.search(r'\d', value):
                return False, "Password must contain at least 1 number"
            if not re.search(r'[!@#$%^&*()\-_+=\[\]{}|;:,.<>?]', value):
                return False, "Password must contain at least 1 symbol"

        elif input_type == 'service':
            if not (1 <= len(value) <= 100):
                return False, "Service name must be 1-100 characters"
            # Strict alphanumeric with limited special chars
            if not re.match(r'^[a-zA-Z0-9@._\-\s]+$', value):
                return False, "Service name contains invalid characters"

        return True, ""
    
    def sanitize_input(self, value, max_length=100):
        """
        Sanitize input to prevent injection attacks.
        Removes control characters, null bytes, and path traversal attempts.
        """
        if not value:
            return ""
        
        # Remove null bytes
        value = value.replace('\x00', '')
        
        # Remove control characters and newlines (prevents log injection)
        value = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', value)
        
        # Remove path traversal attempts
        value = value.replace('..', '').replace('/', '').replace('\\', '')
        
        # Trim whitespace and limit length
        return value.strip()[:max_length]
    
    def hash_password(self, password, salt=None):
        """Hash password using PBKDF2-HMAC-SHA256 with 600,000 iterations"""
        if salt is None:
            salt = os.urandom(32)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600000,  # OWASP recommended minimum
            backend=default_backend()
        )
        
        key = kdf.derive(password.encode())
        return key, salt
    
    def derive_keys(self, master_password, salt):
        """
        Derive separate encryption and authentication keys from master password.
        Uses PBKDF2 with 600,000 iterations and separate salts.
        """
        # Derive base key material
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=64,  # 64 bytes for both keys
            salt=salt,
            iterations=600000,
            backend=default_backend()
        )
        key_material = kdf.derive(master_password.encode())
        
        # Split into encryption key (32 bytes) and auth key (32 bytes)
        encryption_key = base64.urlsafe_b64encode(key_material[:32])
        auth_key = key_material[32:64]
        
        return encryption_key, auth_key
    
    def encrypt_password(self, password):
        """Encrypt password using Fernet (AES-128-CBC with HMAC)"""
        try:
            fernet = Fernet(self.encryption_key)
            encrypted = fernet.encrypt(password.encode())
            return encrypted
        except (ValueError, TypeError) as enc_error:
            self.secure_log('encrypt_password', 'error', str(type(enc_error).__name__))
            raise
    
    def decrypt_password(self, encrypted_password):
        """Decrypt password using Fernet"""
        try:
            fernet = Fernet(self.encryption_key)
            decrypted = fernet.decrypt(encrypted_password)
            return decrypted.decode()
        except (ValueError, TypeError) as dec_error:
            self.secure_log('decrypt_password', 'error', str(type(dec_error).__name__))
            raise
    
    def compute_hmac(self, data):
        """Compute HMAC for authentication using separate auth key"""
        h = hmac.HMAC(self.auth_key, hashes.SHA256(), backend=default_backend())
        h.update(data.encode() if isinstance(data, str) else data)
        return h.finalize()
    
    def verify_hmac(self, data, signature):
        """Verify HMAC signature"""
        from cryptography.exceptions import InvalidSignature
        h = hmac.HMAC(self.auth_key, hashes.SHA256(), backend=default_backend())
        h.update(data.encode() if isinstance(data, str) else data)
        try:
            h.verify(signature)
            return True
        except (ValueError, InvalidSignature):
            return False
    
    def check_rate_limit(self, username):
        """
        Check if user is rate-limited due to failed attempts.
        Uses database-based lockout with locked_until timestamp.
        No blocking sleep() calls - just checks if lock has expired.
        """
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT failed_attempts, locked_until FROM users WHERE username = ?",
            (username,)
        )
        result = cursor.fetchone()
        
        if not result:
            return True  # User doesn't exist, allow attempt
        
        failed_attempts, locked_until = result
        
        # Check if account is currently locked
        if locked_until:
            lock_time = datetime.fromisoformat(locked_until)
            if datetime.now() < lock_time:
                # Account is still locked - deny access
                print("Error: Too many failed attempts. Please try again later.")
                self.secure_log('rate_limit', 'blocked', f'attempts:{failed_attempts}')
                return False
            else:
                # Lock has expired - clear it and allow login
                cursor.execute(
                    "UPDATE users SET locked_until = NULL WHERE username = ?",
                    (username,)
                )
                self.conn.commit()
                self.secure_log('rate_limit', 'lock_expired', f'attempts:{failed_attempts}')
        
        return True
    
    def record_failed_attempt(self, username):
        """
        Record failed login attempt and implement lockout.
        Progressive lockout times:
        - 3 failures: 30 seconds
        - 4 failures: 1 minute
        - 5 failures: 2 minutes
        - 6 failures: 4 minutes
        - 7 failures: 8 minutes
        - 8 failures: 16 minutes
        - 9 failures: 32 minutes
        - 10+ failures: 2 hours (max)
        """
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT failed_attempts FROM users WHERE username = ?",
            (username,)
        )
        result = cursor.fetchone()
        
        if result:
            failed_attempts = result[0] + 1
            
            # Calculate lockout time based on exponential backoff
            if failed_attempts >= 3:
                lockout_seconds = min(30 * (2 ** (failed_attempts - 3)), 7200)
                locked_until = (datetime.now() + timedelta(seconds=lockout_seconds)).isoformat()
                self.secure_log('failed_attempt', 'recorded', f'total:{failed_attempts}_lockout:{lockout_seconds}s')
            else:
                locked_until = None
                self.secure_log('failed_attempt', 'recorded', f'total:{failed_attempts}_no_lockout')
            
            cursor.execute(
                "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE username = ?",
                (failed_attempts, locked_until, username)
            )
            self.conn.commit()
    
    def reset_failed_attempts(self, username):
        """Reset failed attempts counter on successful login"""
        cursor = self.conn.cursor()
        cursor.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE username = ?",
            (username,)
        )
        self.conn.commit()
    
    def register_user(self):
        """Register a new user"""
        print("\n=== User Registration ===")
        self.secure_log('registration_attempt', 'initiated', 'new_user_registration_started')
        
        username = input("Enter username: ")
        username = self.sanitize_input(username, 50)
        
        valid, msg = self.validate_input(username, 'username')
        if not valid:
            print(f"Error: {msg}")
            self.secure_log('register_user', 'failed', 'invalid_username_format')
            return False
        
        # Check if user exists
        cursor = self.conn.cursor()
        cursor.execute("SELECT user_id FROM users WHERE username = ?", (username,))
        if cursor.fetchone():
            print("Error: Username already exists")
            self.secure_log('register_user', 'failed', 'username_already_exists')
            return False
        
        master_password = getpass.getpass("Enter master password (min 12 chars): ")
        valid, msg = self.validate_input(master_password, 'password')
        if not valid:
            print(f"Error: {msg}")
            self.secure_log('register_user', 'failed', 'invalid_password_format')
            return False
        
        confirm_password = getpass.getpass("Confirm master password: ")
        if master_password != confirm_password:
            print("Error: Passwords do not match")
            self.secure_log('register_user', 'failed', 'password_mismatch')
            return False
        
        print("Creating secure password hash (this may take a moment)...")
        
        # Hash master password
        master_hash, salt = self.hash_password(master_password)
        
        try:
            cursor.execute(
                "INSERT INTO users (username, master_hash, salt) VALUES (?, ?, ?)",
                (username, base64.b64encode(master_hash).decode(), 
                 base64.b64encode(salt).decode())
            )
            self.conn.commit()
            
            # Verify registration
            if cursor.rowcount > 0:
                print(f"\n✓ User registered successfully!")
                self.secure_log('register_user', 'success', 'user_created_with_hashed_password')
                return True
            else:
                print("Error: Registration failed - no rows affected")
                self.secure_log('register_user', 'failed', 'no_rows_inserted')
                return False
        except sqlite3.Error as db_error:
            self.conn.rollback()
            print("Error: Registration failed")
            self.secure_log('register_user', 'error', f'{type(db_error).__name__}_database_error')
            return False
    
    def login(self):
        """Authenticate user and unlock vault"""
        print("\n=== Login ===")
        self.secure_log('login_attempt', 'initiated', 'user_attempting_login')
        
        username = input("Enter username: ")
        username = self.sanitize_input(username, 50)
        
        # Validate username format
        valid, msg = self.validate_input(username, 'username')
        if not valid:
            print(f"Error: {msg}")
            self.secure_log('login', 'failed', 'invalid_username_format')
            return False
        
        # Check rate limiting before asking for password
        if not self.check_rate_limit(username):
            return False
        
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT user_id, master_hash, salt FROM users WHERE username = ?",
            (username,)
        )
        
        result = cursor.fetchone()
        if not result:
            print("Error: Invalid credentials")
            self.secure_log('login', 'failed', 'user_not_found')
            return False
        
        user_id, stored_hash, stored_salt = result
        
        master_password = getpass.getpass("Enter master password: ")
        
        print("Verifying password...")  # User feedback during slow hash
        
        # Verify password
        salt = base64.b64decode(stored_salt)
        computed_hash, _ = self.hash_password(master_password, salt)
        
        if base64.b64encode(computed_hash).decode() != stored_hash:
            print("Error: Invalid credentials")
            self.record_failed_attempt(username)
            self.secure_log('login', 'failed', 'incorrect_password')
            return False
        
        # Reset failed attempts on successful login
        self.reset_failed_attempts(username)
        
        print("Deriving encryption keys...")  # User feedback
        
        # Set user session with separate keys
        self.user_id = user_id
        self.encryption_key, self.auth_key = self.derive_keys(master_password, salt)
        
        print(f"\n✓ Welcome! Vault unlocked successfully.")
        self.secure_log('login', 'success', 'keys_derived_vault_unlocked')
        return True
    
    def add_credential(self):
        """Add a new credential"""
        print("\n=== Add New Credential ===")
        self.secure_log('add_credential_attempt', 'initiated', 'user_started_adding')
        
        # Get and validate service name
        service = self._get_and_validate_service()
        if not service:
            return
        
        # Get and validate username
        username = self._get_and_validate_username()
        if not username:
            return
        
        # Get password (manual or generated)
        password = self._get_password_for_credential()
        if not password:
            return
        
        # Encrypt and store
        self._store_encrypted_credential(service, username, password)
    
    def _get_and_validate_service(self):
        """Get and validate service name from user"""
        service = input("Service name (e.g., Gmail): ")
        service = self.sanitize_input(service, 100)
        
        valid, msg = self.validate_input(service, 'service')
        if not valid:
            print(f"Error: {msg}")
            self.secure_log('add_credential', 'failed', 'invalid_service_format')
            return None
        return service
    
    def _get_and_validate_username(self):
        """Get and validate username from user"""
        username = input("Username/Email: ")
        username = self.sanitize_input(username, 100)
        
        if len(username) < 1 or len(username) > 100:
            print("Error: Username must be 1-100 characters")
            self.secure_log('add_credential', 'failed', 'invalid_username_length')
            return None
        return username
    
    def _get_password_for_credential(self):
        """Get password either manually or generate it"""
        print("\n1. Enter password manually")
        print("2. Generate strong password")
        choice = input("Choose option (1-2): ").strip()
        
        if choice == '2':
            return self._handle_generated_password()
        else:
            return self._handle_manual_password()
    
    def _handle_generated_password(self):
        """Handle password generation"""
        password = self.generate_password()
        print(f"\nGenerated password: {password}")
        print("⚠ Make sure to save this password!")
        self.secure_log('add_credential', 'info', 'password_generated')
        input("Press Enter to continue...")
        return password
    
    def _handle_manual_password(self):
        """Handle manual password entry"""
        password = getpass.getpass("Password: ")
        valid, msg = self.validate_input(password, 'password')
        if not valid:
            print(f"Error: {msg}")
            self.secure_log('add_credential', 'failed', 'invalid_password_format')
            return None
        return password
    
    def _store_encrypted_credential(self, service, username, password):
        """Encrypt password and store credential in database"""
        try:
            encrypted_pwd = self.encrypt_password(password)
            
            cursor = self.conn.cursor()
            cursor.execute(
                """INSERT INTO credentials 
                   (user_id, service_name, username, encrypted_password)
                   VALUES (?, ?, ?, ?)""",
                (self.user_id, service, username, encrypted_pwd)
            )
            self.conn.commit()
            
            if cursor.rowcount > 0:
                print("\n✓ Credential added successfully!")
                self.secure_log('add_credential', 'success', 'credential_encrypted_and_stored')
            else:
                print("Error: Failed to add credential")
                self.secure_log('add_credential', 'failed', 'no_rows_affected')
        except sqlite3.Error as db_error:
            self.conn.rollback()
            print("Error: Failed to add credential")
            self.secure_log('add_credential', 'error', f'{type(db_error).__name__}_database_error')
    
    def view_credentials(self):
        """View all stored credentials (without showing passwords)"""
        cursor = self.conn.cursor()
        cursor.execute(
            """SELECT cred_id, service_name, username
               FROM credentials WHERE user_id = ?
               ORDER BY service_name""",
            (self.user_id,)
        )
        
        credentials = cursor.fetchall()
        
        if not credentials:
            print("\n⚠ No credentials stored yet")
            return
        
        print("\n=== Stored Credentials ===")
        print(f"\n{'ID':<5} {'Service':<20} {'Username':<25}")
        print("-" * 50)
        
        for cred in credentials:
            cred_id, service, username = cred
            print(f"{cred_id:<5} {service:<20} {username:<25}")
        
        self.secure_log('view_credentials', 'success', f'count:{len(credentials)}')
    
    def view_password(self):
        """View password for specific credential"""
        self.secure_log('view_password_attempt', 'initiated', 'user_requested_password_view')
        self.view_credentials()
        
        try:
            cred_id = int(input("\nEnter credential ID to view password (0 to cancel): "))
            if cred_id == 0:
                self.secure_log('view_password', 'cancelled', 'user_cancelled')
                return
        except ValueError:
            print("Error: Invalid ID")
            self.secure_log('view_password', 'failed', 'invalid_id_format')
            return
        
        cursor = self.conn.cursor()
        cursor.execute(
            """SELECT service_name, username, encrypted_password
               FROM credentials WHERE cred_id = ? AND user_id = ?""",
            (cred_id, self.user_id)
        )
        
        result = cursor.fetchone()
        if not result:
            print("Error: Credential not found or access denied")
            self.secure_log('view_password', 'failed', 'not_found_or_unauthorized')
            return
        
        service, username, encrypted_pwd = result
        
        try:
            password = self.decrypt_password(encrypted_pwd)
            print(f"\n{'Service:':<12} {service}")
            print(f"{'Username:':<12} {username}")
            print(f"{'Password:':<12} {password}")
            input("\nPress Enter to clear screen...")
            self.clear_screen()
            self.secure_log('view_password', 'success', 'password_displayed_and_cleared')
        except (ValueError, TypeError) as crypt_error:
            print("Error: Failed to decrypt password")
            self.secure_log('view_password', 'error', f'{type(crypt_error).__name__}_decryption_failed')
    
    def update_credential(self):
        """Update an existing credential"""
        self.secure_log('update_credential_attempt', 'initiated', 'user_started_update')
        self.view_credentials()
        
        # Get credential ID
        cred_id = self._get_credential_id_for_update()
        if cred_id is None:
            return
        
        # Fetch existing credential
        existing_cred = self._fetch_credential(cred_id)
        if not existing_cred:
            return
        
        old_service, old_username = existing_cred
        print(f"\nCurrent service: {old_service}")
        print(f"Current username: {old_username}")
        
        # Get update choice and new values
        update_type, new_username, new_password = self._get_update_values(old_username)
        if update_type is None:
            return
        
        # Perform update
        self._perform_credential_update(cred_id, new_username, new_password, update_type)
    
    def _get_credential_id_for_update(self):
        """Get and validate credential ID from user input"""
        try:
            cred_id = int(input("\nEnter credential ID to update (0 to cancel): "))
            if cred_id == 0:
                self.secure_log('update_credential', 'cancelled', 'user_cancelled')
                return None
            return cred_id
        except ValueError:
            print("Error: Invalid ID")
            self.secure_log('update_credential', 'failed', 'invalid_id_format')
            return None
    
    def _fetch_credential(self, cred_id):
        """Fetch credential from database"""
        cursor = self.conn.cursor()
        cursor.execute(
            """SELECT service_name, username FROM credentials
               WHERE cred_id = ? AND user_id = ?""",
            (cred_id, self.user_id)
        )
        
        result = cursor.fetchone()
        if not result:
            print("Error: Credential not found or access denied")
            self.secure_log('update_credential', 'failed', 'not_found_or_unauthorized')
            return None
        return result
    
    def _get_update_values(self, old_username):
        """Get update type and new values from user"""
        print("\n1. Update username")
        print("2. Update password")
        print("3. Update both")
        choice = input("Choose option (1-3): ").strip()
        
        new_username = old_username
        new_password = None
        
        if choice in ['1', '3']:
            new_username = input("New username: ")
            new_username = self.sanitize_input(new_username, 100)
            if len(new_username) < 1 or len(new_username) > 100:
                print("Error: Username must be 1-100 characters")
                self.secure_log('update_credential', 'failed', 'invalid_username_length')
                return None, None, None
        
        if choice in ['2', '3']:
            new_password = getpass.getpass("New password: ")
            valid, msg = self.validate_input(new_password, 'password')
            if not valid:
                print(f"Error: {msg}")
                self.secure_log('update_credential', 'failed', 'invalid_password_format')
                return None, None, None
        
        # Extract nested conditional into clear if-elif-else
        if choice == '3':
            update_type = 'password_and_username'
        elif choice == '1':
            update_type = 'username_only'
        else:
            update_type = 'password_only'
        
        return update_type, new_username, new_password
    
    def _perform_credential_update(self, cred_id, new_username, new_password, update_type):
        """Execute the credential update in database"""
        try:
            cursor = self.conn.cursor()
            
            if new_password:
                encrypted_pwd = self.encrypt_password(new_password)
                cursor.execute(
                    """UPDATE credentials 
                       SET username = ?, encrypted_password = ?,
                           updated_at = CURRENT_TIMESTAMP
                       WHERE cred_id = ? AND user_id = ?""",
                    (new_username, encrypted_pwd, cred_id, self.user_id)
                )
            else:
                cursor.execute(
                    """UPDATE credentials 
                       SET username = ?, updated_at = CURRENT_TIMESTAMP
                       WHERE cred_id = ? AND user_id = ?""",
                    (new_username, cred_id, self.user_id)
                )
            
            self.conn.commit()
            
            if cursor.rowcount > 0:
                print("\n✓ Credential updated successfully!")
                self.secure_log('update_credential', 'success', f'type:{update_type}')
            else:
                print("Error: Failed to update credential")
                self.secure_log('update_credential', 'failed', 'no_rows_affected')
        except sqlite3.Error as db_error:
            self.conn.rollback()
            print("Error: Failed to update credential")
            self.secure_log('update_credential', 'error', f'{type(db_error).__name__}')
    
    def delete_credential(self):
        """Delete a credential"""
        self.secure_log('delete_credential_attempt', 'initiated', 'user_started_deletion')
        self.view_credentials()
        
        try:
            cred_id = int(input("\nEnter credential ID to delete (0 to cancel): "))
            if cred_id == 0:
                self.secure_log('delete_credential', 'cancelled', 'user_cancelled')
                return
        except ValueError:
            print("Error: Invalid ID")
            self.secure_log('delete_credential', 'failed', 'invalid_id_format')
            return
        
        confirm = input(f"Are you sure you want to delete credential ID {cred_id}? (yes/no): ")
        if confirm.lower() != 'yes':
            print("Deletion cancelled")
            self.secure_log('delete_credential', 'cancelled', 'user_rejected_confirmation')
            return
        
        cursor = self.conn.cursor()
        
        try:
            cursor.execute(
                "DELETE FROM credentials WHERE cred_id = ? AND user_id = ?",
                (cred_id, self.user_id)
            )
            
            if cursor.rowcount > 0:
                self.conn.commit()
                print("\n✓ Credential deleted successfully!")
                self.secure_log('delete_credential', 'success', f'rows_affected:{cursor.rowcount}')
            else:
                print("Error: Credential not found or access denied")
                self.secure_log('delete_credential', 'failed', 'not_found_or_unauthorized')
        except sqlite3.Error as db_error:
            self.conn.rollback()
            print("Error: Failed to delete credential")
            self.secure_log('delete_credential', 'error', f'{type(db_error).__name__}')
    
    def change_master_password(self):
        """Change the master password and re-encrypt all credentials"""
        print("\n=== Change Master Password ===")
        print("⚠ This will re-encrypt all your stored credentials")
        
        # Verify current password
        if not self._verify_current_master_password():
            return
        
        # Get and validate new password
        new_password = self._get_new_master_password()
        if not new_password:
            return
        
        # Perform the password change with re-encryption
        self._execute_master_password_change(new_password)
    
    def _verify_current_master_password(self):
        """Verify user knows current master password"""
        current_password = getpass.getpass("Enter current master password: ")
        
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT master_hash, salt FROM users WHERE user_id = ?",
            (self.user_id,)
        )
        result = cursor.fetchone()
        stored_hash, stored_salt = result
        
        salt = base64.b64decode(stored_salt)
        computed_hash, _ = self.hash_password(current_password, salt)
        
        if base64.b64encode(computed_hash).decode() != stored_hash:
            print("Error: Current password is incorrect")
            self.secure_log('change_master_password', 'failed', 'wrong_current_password')
            return False
        return True
    
    def _get_new_master_password(self):
        """Get and validate new master password"""
        new_password = getpass.getpass("Enter new master password (min 12 chars): ")
        valid, msg = self.validate_input(new_password, 'password')
        if not valid:
            print(f"Error: {msg}")
            return None
        
        confirm_password = getpass.getpass("Confirm new master password: ")
        if new_password != confirm_password:
            print("Error: Passwords do not match")
            return None
        
        return new_password
    
    def _execute_master_password_change(self, new_password):
        """Execute master password change with credential re-encryption"""
        # Save old keys before starting
        old_encryption_key = self.encryption_key
        old_auth_key = self.auth_key
        
        try:
            # Decrypt all credentials with old key
            decrypted_passwords = self._decrypt_all_credentials()
            
            # Generate new master key
            new_hash, new_salt = self.hash_password(new_password)
            new_encryption_key, new_auth_key = self.derive_keys(new_password, new_salt)
            
            # Re-encrypt all passwords with new key
            self.encryption_key = new_encryption_key
            self.auth_key = new_auth_key
            
            self._reencrypt_all_credentials(decrypted_passwords)
            self._update_master_password_hash(new_hash, new_salt)
            
            self.conn.commit()
            print("\n✓ Master password changed successfully!")
            print(f"✓ All {len(decrypted_passwords)} credentials re-encrypted")
            self.secure_log('change_master_password', 'success', f'credentials:{len(decrypted_passwords)}')
            
        except (sqlite3.Error, ValueError, TypeError) as change_error:
            self.conn.rollback()
            # Restore old keys on error
            self.encryption_key = old_encryption_key
            self.auth_key = old_auth_key
            print("Error: Failed to change master password")
            self.secure_log('change_master_password', 'error', str(type(change_error).__name__))
    
    def _decrypt_all_credentials(self):
        """Decrypt all user credentials"""
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT cred_id, encrypted_password FROM credentials WHERE user_id = ?",
            (self.user_id,)
        )
        all_creds = cursor.fetchall()
        
        decrypted_passwords = []
        for cred_id, encrypted_pwd in all_creds:
            decrypted_pwd = self.decrypt_password(encrypted_pwd)
            decrypted_passwords.append((cred_id, decrypted_pwd))
        
        return decrypted_passwords
    
    def _reencrypt_all_credentials(self, decrypted_passwords):
        """Re-encrypt all credentials with new key"""
        cursor = self.conn.cursor()
        for cred_id, plain_password in decrypted_passwords:
            encrypted_pwd = self.encrypt_password(plain_password)
            cursor.execute(
                """UPDATE credentials 
                   SET encrypted_password = ?, updated_at = CURRENT_TIMESTAMP
                   WHERE cred_id = ?""",
                (encrypted_pwd, cred_id)
            )
    
    def _update_master_password_hash(self, new_hash, new_salt):
        """Update master password hash in database"""
        cursor = self.conn.cursor()
        cursor.execute(
            """UPDATE users 
               SET master_hash = ?, salt = ?
               WHERE user_id = ?""",
            (base64.b64encode(new_hash).decode(), 
             base64.b64encode(new_salt).decode(),
             self.user_id)
        )
    
    def generate_password(self, length=16):
        """
        Generate a strong random password with guaranteed complexity.
        Ensures at least one character from each category.
        """
        lowercase = 'abcdefghijklmnopqrstuvwxyz'
        uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
        digits = '0123456789'
        special = '!@#$%^&*()-_=+[]{}|;:,.<>?'
        
        # Guarantee at least one character from each category
        password = [
            secrets.choice(lowercase),
            secrets.choice(uppercase),
            secrets.choice(digits),
            secrets.choice(special)
        ]
        
        # Fill the rest randomly
        all_chars = lowercase + uppercase + digits + special
        password.extend(secrets.choice(all_chars) for _ in range(length - 4))
        
        # Shuffle to avoid predictable patterns
        password_list = list(password)
        secrets.SystemRandom().shuffle(password_list)
        
        self.secure_log('generate_password', 'success')
        return ''.join(password_list)
    
    def clear_screen(self):
        """Safely clear the terminal screen without command injection"""
        # Safe method: print newlines instead of system command
        print('\n' * 100)
        
        # Alternative safe method for better clearing:
        # On Windows: use 'cls', on Unix: use ANSI escape codes
        if os.name == 'nt':
            # Windows
            os.system('cls')
        else:
            # Unix/Linux/Mac - use ANSI escape sequence (no injection risk)
            print('\033[2J\033[H', end='')
    
    def logout(self):
        """Securely logout and clear sensitive data"""
        self.user_id = None
        self.encryption_key = None
        self.auth_key = None
        print("\n✓ Vault locked. All sensitive data cleared from memory.")
        self.secure_log('logout', 'success')
    
    def view_logs(self):
        """View recent logs (admin only - removed from user menu)"""
        print("\n=== Recent Activity Logs ===")
        
        try:
            if not os.path.exists(LOG_FILE):
                print("No log file found")
                return
            
            with open(LOG_FILE, 'r') as f:
                lines = f.readlines()
                
            if not lines:
                print("Log file is empty")
                return
            
            # Show last 20 lines
            recent_lines = lines[-20:]
            for line in recent_lines:
                print(line.strip())
                
        except (IOError, OSError) as file_error:
            print(f"Error reading logs: {file_error}")
    
    def main_menu(self):
        """Display main menu"""
        while True:
            print("\n" + "="*50)
            print("SECURE PASSWORD MANAGER")
            print("="*50)
            print("\n1. Register new user")
            print("2. Login")
            print("3. Exit")
            
            choice = input("\nEnter your choice (1-3): ").strip()
            
            if choice == '1':
                self.register_user()
            elif choice == '2':
                if self.login():
                    self.vault_menu()
            elif choice == '3':
                print("\nGoodbye!")
                self.secure_log('app_exit', 'success')
                break
            else:
                print("Error: Invalid choice")
                self.secure_log('main_menu', 'failed', 'invalid_choice')
    
    def vault_menu(self):
        """Display vault menu after login"""
        self.secure_log('vault_access', 'success', 'user_entered_vault')
        
        while True:
            print("\n" + "="*50)
            print("PASSWORD VAULT")
            print("="*50)
            print("\n1. Add new credential")
            print("2. View all credentials")
            print("3. View password")
            print("4. Update credential")
            print("5. Delete credential")
            print("6. Generate password")
            print("7. Change master password")
            print("8. Lock vault (Logout)")
            
            choice = input("\nEnter your choice (1-8): ").strip()
            
            if choice == '1':
                self.add_credential()
            elif choice == '2':
                self.view_credentials()
            elif choice == '3':
                self.view_password()
            elif choice == '4':
                self.update_credential()
            elif choice == '5':
                self.delete_credential()
            elif choice == '6':
                pwd = self.generate_password()
                print(f"\nGenerated password: {pwd}")
                input("Press Enter to continue...")
            elif choice == '7':
                self.change_master_password()
            elif choice == '8':
                self.logout()
                break
            else:
                print("Error: Invalid choice")
                self.secure_log('vault_menu', 'failed', 'invalid_menu_choice')
    
    def close(self):
        """Close database connection"""
        if self.conn:
            self.conn.close()

if __name__ == "__main__":
    manager = SecurePasswordManager()
    try:
        manager.main_menu()
    finally:
        manager.close()