# Secure Authentication System

## 1. Project Overview

This project implements a secure authentication system
using Python, Flask, and SQLite.

The system provides secure user registration, login,
password protection, account lockout, session management,
and role-based access control (RBAC).

## 2. Technologies Used

- Python
- Flask
- Flask-WTF
- SQLite
- HTML and CSS
- GitHub Codespaces
- PBKDF2-HMAC-SHA256

## 3. Main Features

### User Authentication

- User registration
- Username and email validation
- Duplicate account prevention
- Secure login and logout
- Session management

### Password Security

- PBKDF2-HMAC-SHA256
- 600,000 iterations
- Unique random salt for each password
- Secure password verification
- No plaintext password storage

### Account Lockout

- Maximum of 5 consecutive failed login attempts
- Account lockout for 15 minutes
- Login prevention during the lockout period
- Automatic lockout expiration
- Failed attempts reset after successful login

### Role-Based Access Control

Administrator:
- Access the Admin Dashboard
- View all user accounts
- View account lockout status
- Manage user roles
- View account statistics

Regular User:
- Access the User Dashboard
- View personal account information
- Cannot access administrator functions

### Additional Security Controls

- CSRF protection
- Parameterized SQL queries
- Secure session cookies
- HTTP security headers
- Server-side role verification
- Sensitive file exclusion using .gitignore

## 4. Project Structure

```text
secure-authentication-system/
├── app.py
├── database.py
├── security.py
├── create_admin.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   └── admin.html
├── static/
│   └── style.css
└── instance/
    ├── users.db
    └── secret_key
```

The instance directory is generated locally and is not
included in the GitHub repository.

## 5. Installation

Open the repository using GitHub Codespaces.

Create a virtual environment:

```bash
python -m venv .venv
```

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Install the required dependencies:

```bash
pip install -r requirements.txt
```

Initialize the database:

```bash
python database.py
```

Create an administrator account:

```bash
python create_admin.py
```

Enter and confirm an administrator password containing
at least 12 characters.

## 6. Running the Application

Start the Flask application:

```bash
python -u app.py
```

Open forwarded port 5000 in GitHub Codespaces.

Keep the forwarded port private.

Register regular user accounts through the registration
page.

## 7. Database Structure

The Users table contains the following fields:

| Field | Data Type |
|---|---|
| user_id | INTEGER |
| username | TEXT |
| email | TEXT |
| password_hash | TEXT |
| role | TEXT |
| failed_attempts | INTEGER |
| locked_until | DATETIME |

## 8. Basic Functional Verification

The following functions were verified during implementation:

- Successful user registration
- Duplicate account prevention
- Password hashing and verification
- Unique password salt
- Successful and unsuccessful login
- Successful logout
- Unauthenticated access prevention
- Account lockout after five failed attempts
- Login prevention during account lockout
- Successful login after lockout expiration
- Failed attempts reset
- Administrator dashboard
- User role modification
- Unauthorized administrator access prevention

Comprehensive security testing will be conducted
during the testing and security analysis phase.

## 9. Security Notes

Database files, secret keys, environment files,
and virtual environments are excluded from Git.

Administrator passwords must not be stored in
the source code or README file.

This application is an educational prototype.
The Flask development server is not intended
for production deployment.

## 10. Implementation Status

Core implementation and basic functional verification
have been completed.

The system is ready for further testing and security
analysis.