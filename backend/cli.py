import argparse
import pyotp
import qrcode
import sys
import os
from argon2 import PasswordHasher
from models import User, initialize_db

# Path to the shadow file used by the PAM module
SHADOW_FILE = '/home/ankit/os-ca/config/shadow'

def update_shadow_file():
    """Updates the flat shadow file for PAM module usage."""
    try:
        users = User.select()
        with open(SHADOW_FILE, 'w') as f:
            for user in users:
                f.write(f"{user.username}:{user.password_hash}\n")
        print(f"Updated shadow file at {SHADOW_FILE}")
    except Exception as e:
        print(f"Error updating shadow file: {e}")

def add_user(username, password):
    ph = PasswordHasher()
    hash = ph.hash(password)
    
    try:
        User.create(username=username, password_hash=hash, is_mfa_enabled=False)
        print(f"User {username} added.")
        update_shadow_file()
    except Exception as e:
        print(f"Error adding user: {e}")

def enroll_mfa(username):
    try:
        user = User.get(User.username == username)
        secret = pyotp.random_base32()
        user.totp_secret = secret
        user.is_mfa_enabled = True
        user.save()
        
        print(f"MFA Secret for {username}: {secret}")
        uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="SecureAuthOS")
        print("OTP URI:", uri)
        
        # Generate QR code (terminal)
        qr = qrcode.QRCode()
        qr.add_data(uri)
        qr.print_ascii()
        
    except User.DoesNotExist:
        print(f"User {username} not found.")

def main():
    initialize_db()
    
    # Ensure config dir exists
    os.makedirs(os.path.dirname(SHADOW_FILE), exist_ok=True)

    parser = argparse.ArgumentParser(description="Secure Auth Admin CLI")
    subparsers = parser.add_subparsers(dest='command')

    add_parser = subparsers.add_parser('add-user')
    add_parser.add_argument('username')
    add_parser.add_argument('password')

    enroll_parser = subparsers.add_parser('enroll-mfa')
    enroll_parser.add_argument('username')

    args = parser.parse_args()

    if args.command == 'add-user':
        add_user(args.username, args.password)
    elif args.command == 'enroll-mfa':
        enroll_mfa(args.username)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
