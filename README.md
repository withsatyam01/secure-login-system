# Secure Login System

A secure login web application built using Python, Flask, SQLite, HTML and CSS.

## Features

- User registration
- Secure user login
- Password hashing using PBKDF2
- Input validation
- Protection from basic SQL injection using parameterized queries
- Session management
- Logout functionality
- 30-minute session expiry
- Responsive and clean user interface

## Project Structure

```text
secure-login-system
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
├── templates
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   └── dashboard.html
└── static
    └── style.css
```

## Installation

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the required package:

```bash
python -m pip install -r requirements.txt
```

## Run the Application

```bash
python app.py
```

Open this address:

```text
http://127.0.0.1:5000
```

## Password Requirements

The password must contain:

- At least 8 characters
- One uppercase letter
- One lowercase letter
- One number
- One special character

Example:

```text
Satyam@123
```

## Security Features

- Passwords are stored as hashes, not plain text
- PBKDF2-SHA256 password hashing is used
- Parameterized SQLite queries help prevent SQL injection
- Session cookies use HttpOnly and SameSite settings
- Sessions expire after 30 minutes
- User input is validated before database storage
- Logout clears the active session

## Technologies Used

- Python 3
- Flask
- SQLite
- Werkzeug
- HTML
- CSS

## Important Note

The `users.db` file and `.venv` folder are excluded from GitHub using `.gitignore`.

This project is intended for educational and local development purposes.

## Author

Satyam Richhariya