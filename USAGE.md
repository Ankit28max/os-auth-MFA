# Secure Authentication Module - Usage Guide

## Installation

1. **Install Dependencies**:
   ```bash
   sudo apt-get install libpam0g-dev libcurl4-openssl-dev libargon2-dev python3-pip
   pip3 install -r backend/requirements.txt
   ```

2. **Build PAM Module**:
   ```bash
   cd pam_module
   make
   sudo cp pam_secure_auth.so /usr/lib/security/
   ```

3. **Setup Backend**:
   ```bash
   cd backend
   # Initialize DB and add a user
   python3 cli.py add-user <username> <password>
   # Enroll MFA
   python3 cli.py enroll-mfa <username>
   # Start Service
   python3 app.py
   ```

## Configuration

Add the following line to your PAM configuration (e.g., `/etc/pam.d/common-auth` or `/etc/pam.d/sshd`):

```
auth    required    pam_secure_auth.so
```

Ensure the backend service is running on `http://localhost:5000`.

## Security Notes

- **Passwords**: Stored using Argon2 hashing.
- **MFA**: TOTP secrets are stored in an encrypted SQLite database (SQLCipher recommended for production).
- **Communication**: PAM module talks to backend via HTTP (Use HTTPS in production).
- **Rate Limiting**: Backend enforces rate limits on MFA verification attempts.
