# Login Attempt Control System

## Project Overview
The Login Attempt Control System is a Python-based security application designed to prevent brute-force login attacks. It locks a user account temporarily after five consecutive failed login attempts.

## Objectives
- Prevent repeated unauthorized login attempts.
- Track failed login attempts using usernames.
- Temporarily lock accounts for 15 minutes after five consecutive failures.
- Record login activities with IP addresses.
- Maintain security audit logs for monitoring.

## Technologies Used
- Python
- SQLite Database
- SQL
- Hashlib (PBKDF2 password hashing)
- Logging Module

## Key Features
1. Secure password hashing using PBKDF2-HMAC-SHA256.
2. Failed login attempt counter.
3. Automatic account lockout after five failed attempts.
4. Temporary lockout for 15 minutes.
5. Login event tracking with IP addresses.
6. Security audit logging.
7. Brute-force attack simulation.

## Demo Credentials
- Username: admin
- Password: Admin@123
- Username: testuser
- Password: Test@12345

*These are demo credentials for local testing only.*

## How to Run

Install Python 3, then open the project folder in the terminal.

Run the application:

```bash
python login_attempt_control.py
```

Run the brute-force simulation:

```bash
python login_attempt_control.py --simulate
```

## Test Results
- Four incorrect login attempts were recorded.
- The fifth incorrect attempt triggered a 15-minute account lockout.
- Further login attempts were blocked during the lockout period.
- A successful login was verified using the admin account.
- All events were recorded in the security audit log.

## Project Structure

```text
Login-Attempt-Control-System/
│
├── login_attempt_control.py
├── security_audit.log
├── login_security.db
├── README.md
├── test_logs/
│   └── security_audit_log.txt
│
└── screenshots/
    ├── audit_log.png
    ├── brute_force_simulation.png
    ├── account_lockout.png
    └── successful_login.png
```

## Conclusion
The Login Attempt Control System demonstrates a basic authentication security mechanism that helps prevent brute-force attacks through failed login tracking, temporary account lockout, and security audit logging.