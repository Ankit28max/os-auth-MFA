# Secure Authentication Module

A custom Linux PAM module implementing secure password verification (Argon2) and Multi-Factor Authentication (TOTP) via a secure backend service.

## Architecture

- **PAM Module (C)**: Handles system authentication requests, verifies passwords locally, and communicates with the backend for MFA.
- **Backend Service (Python)**: Manages MFA secrets, verifies TOTP codes, and logs authentication attempts.
- **Storage**: Encrypted SQLite database (SQLCipher).

## Prerequisites

- `libpam0g-dev`
- `libcurl4-openssl-dev`
- `libargon2-dev`
- Python 3.8+

## Usage

(Coming soon)
