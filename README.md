# 🔒 SQLi Shield — SQL Injection Detection System

A comprehensive, interactive web application built with **Flask** and **SQLite** that demonstrates SQL injection vulnerabilities, their prevention through parameterized queries, and real-time attack detection using a custom **Web Application Firewall (WAF)** middleware.

> ⚠️ **Educational Use Only** — This project contains intentionally vulnerable code for learning purposes. **Never deploy vulnerable routes in a production environment.**

---

## 📑 Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation & Setup](#installation--setup)
- [Running the Application](#running-the-application)
- [Application Routes](#application-routes)
- [WAF Detection Patterns](#waf-detection-patterns)
- [API Reference](#api-reference)
- [Database Schema](#database-schema)
- [How It Works](#how-it-works)
- [Example SQL Injection Payloads](#example-sql-injection-payloads)
- [Screenshots](#screenshots)
- [Technologies Used](#technologies-used)
- [License](#license)

---

## Overview

SQL injection remains one of the most critical web application vulnerabilities (consistently ranked in the **OWASP Top 10**). This project provides a hands-on learning environment where users can:

1. **Attack** — Attempt SQL injection on deliberately vulnerable login and search pages.
2. **Defend** — See how the same functionality, built with parameterized queries, is immune to the same attacks.
3. **Detect** — Observe how a WAF middleware identifies and blocks malicious payloads in real time.
4. **Analyze** — Use the monitoring dashboard to review attack logs, severity breakdowns, and source IPs.
5. **Test** — Use the built-in Payload Tester to check any string against the WAF's detection rules.

---

## Features

| Feature | Description |
|---|---|
| **Vulnerable Login & Search** | Intentionally insecure routes using string concatenation in SQL queries |
| **Secure Login & Search** | Properly secured routes using parameterized queries and password hashing |
| **WAF Middleware** | WSGI middleware that intercepts requests, inspects parameters, and blocks SQL injection attempts |
| **Real-Time Dashboard** | Monitoring interface with attack statistics, severity breakdown, and detailed logs |
| **Payload Tester** | Interactive tool to test any payload against all 12 WAF detection rules |
| **WAF Controls** | Toggle WAF on/off, switch between BLOCK and LOG modes via the dashboard |
| **Attack Logging** | All detected attacks are logged to the database with timestamp, IP, payload, and severity |
| **Seed Data** | Pre-populated users and products for immediate testing |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Client (Browser)                         │
└────────────────────────────┬────────────────────────────────────┘
                             │ HTTP Request
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                    WAF Middleware (waf_middleware.py)            │
│  ┌───────────────────────────────────────────────────────────┐  │
│  │  1. Check if endpoint is protected                        │  │
│  │  2. Extract GET params & POST form data                   │  │
│  │  3. Run each value against 12 regex detection patterns    │  │
│  │  4. If match found:                                       │  │
│  │     • BLOCK mode → Return 403 Forbidden                   │  │
│  │     • LOG mode   → Log attack, pass request through       │  │
│  │  5. Log attack details to attack_logs table                │  │
│  └───────────────────────────────────────────────────────────┘  │
└────────────────────────────┬────────────────────────────────────┘
                             │ (if allowed)
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                     Flask Application (app.py)                  │
│                                                                 │
│  ┌──────────────────┐  ┌──────────────────┐  ┌──────────────┐  │
│  │  vuln_bp          │  │  secure_bp        │  │  Main Routes │  │
│  │  /vuln/login      │  │  /secure/login    │  │  /           │  │
│  │  /vuln/search     │  │  /secure/search   │  │  /dashboard  │  │
│  │  /vuln/dashboard  │  │  /secure/dashboard│  │  /tester     │  │
│  │  /vuln/logout     │  │  /secure/logout   │  │  /api/*      │  │
│  └────────┬─────────┘  └────────┬─────────┘  └──────┬───────┘  │
│           │ String concat       │ Parameterized      │          │
│           │ (VULNERABLE)        │ queries (SECURE)   │          │
└───────────┼─────────────────────┼────────────────────┼──────────┘
            │                     │                    │
            ▼                     ▼                    ▼
┌─────────────────────────────────────────────────────────────────┐
│                  SQLite Database (database.db)                   │
│                                                                 │
│   ┌──────────┐    ┌───────────┐    ┌──────────────────┐        │
│   │  users   │    │ products  │    │   attack_logs    │        │
│   └──────────┘    └───────────┘    └──────────────────┘        │
└─────────────────────────────────────────────────────────────────┘
```

---

## Project Structure

```
sql-injection/
├── app.py                  # Main Flask application & entry point
├── database.py             # Database initialization, connection, seeding
├── vuln_routes.py          # Intentionally vulnerable routes (Blueprint)
├── secure_routes.py        # Secure routes with parameterized queries (Blueprint)
├── waf_middleware.py        # WAF middleware with regex-based SQLi detection
├── requirements.txt        # Python dependencies
├── database.db             # SQLite database (auto-created on first run)
├── static/
│   └── css/
│       └── style.css       # Application stylesheet
└── templates/
    ├── base.html            # Base template with navigation & layout
    ├── home.html            # Landing page with feature cards
    ├── vuln_login.html      # Vulnerable login form
    ├── vuln_search.html     # Vulnerable product search
    ├── vuln_dashboard.html  # Post-login dashboard (vulnerable side)
    ├── secure_login.html    # Secure login form
    ├── secure_search.html   # Secure product search
    ├── secure_dashboard.html# Post-login dashboard (secure side)
    ├── dashboard.html       # WAF monitoring dashboard
    └── tester.html          # Interactive payload tester
```

---

## Prerequisites

- **Python 3.10+** (tested with Python 3.12)
- **pip** (Python package manager)

No external database server required — the application uses **SQLite** which is bundled with Python.

---

## Installation & Setup

### 1. Clone or download the project

```bash
cd "sql injection"
```

### 2. (Optional) Create a virtual environment

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

The project requires only two packages:

| Package | Version | Purpose |
|---|---|---|
| `Flask` | 3.0.0 | Web framework |
| `Werkzeug` | 3.0.1 | WSGI utilities (Flask dependency) |

### 4. Initialize the database

The database is automatically created when the application starts. You can also initialize it manually:

```bash
python database.py
```

This creates `database.db` with the following seed data:

**Users:**

| Username | Password | Role |
|---|---|---|
| `admin` | `admin123` | admin |
| `john` | `password` | user |
| `jane` | `jane2024` | user |
| `bob` | `bob_pass` | user |
| `alice` | `alice99` | moderator |

> Note: Passwords are stored as SHA-256 hashes. The vulnerable login route does **not** hash passwords before comparison (making it susceptible to injection), while the secure route properly hashes input before querying.

**Products:** 10 sample products across Electronics, Accessories, Office, and Furniture categories.

---

## Running the Application

```bash
python app.py
```

Output:

```
[+] Database initialized at /path/to/database.db

============================================================
  SQL INJECTION DETECTION SYSTEM
  http://127.0.0.1:5000
============================================================
  [Home]       http://127.0.0.1:5000/
  [Vuln Login] http://127.0.0.1:5000/vuln/login
  [Vuln Search]http://127.0.0.1:5000/vuln/search
  [Safe Login] http://127.0.0.1:5000/secure/login
  [Safe Search]http://127.0.0.1:5000/secure/search
  [Dashboard]  http://127.0.0.1:5000/dashboard
  [Tester]     http://127.0.0.1:5000/tester
============================================================
```

The application runs on **http://127.0.0.1:5000** with debug mode enabled.

---

## Application Routes

### Public Pages

| Route | Description |
|---|---|
| `GET /` | Home page with feature overview and navigation cards |
| `GET /dashboard` | WAF monitoring dashboard with stats, charts, and attack logs |
| `GET /tester` | Interactive payload tester interface |

### Vulnerable Routes (Blueprint: `/vuln`)

| Route | Method | Description |
|---|---|---|
| `/vuln/login` | GET, POST | Login form — **uses string concatenation** in SQL query |
| `/vuln/search` | GET, POST | Product search — **uses string concatenation** in SQL query |
| `/vuln/dashboard` | GET | Post-login dashboard (session required) |
| `/vuln/logout` | GET | Clears session and redirects to login |

### Secure Routes (Blueprint: `/secure`)

| Route | Method | Description |
|---|---|---|
| `/secure/login` | GET, POST | Login form — **uses parameterized queries** with password hashing |
| `/secure/search` | GET, POST | Product search — **uses parameterized queries** with `?` placeholders |
| `/secure/dashboard` | GET | Post-login dashboard (session required) |
| `/secure/logout` | GET | Clears session and redirects to login |

### API Endpoints

| Route | Method | Description |
|---|---|---|
| `/api/waf/toggle` | POST | Toggle WAF enabled/disabled |
| `/api/waf/mode` | POST | Switch WAF mode (BLOCK ↔ LOG) |
| `/api/waf/status` | GET | Get current WAF status and mode |
| `/api/waf/clear-logs` | POST | Delete all entries from the `attack_logs` table |
| `/api/test-payload` | POST | Test a payload against WAF rules (JSON body: `{"payload": "..."}`) |

---

## WAF Detection Patterns

The WAF middleware uses **12 regex-based detection rules** to identify SQL injection attempts:

| # | Pattern Name | Severity | Description | Example Payload |
|---|---|---|---|---|
| 1 | Tautology Attack (OR-based) | 🔴 HIGH | Detects OR/AND-based tautologies | `' OR '1'='1` |
| 2 | Tautology Attack (Always True) | 🔴 HIGH | Detects always-true conditions | `OR 1=1` |
| 3 | UNION SELECT Attack | 🔴 CRITICAL | Detects UNION-based data extraction | `' UNION SELECT * FROM users --` |
| 4 | SQL Comment Injection | 🟡 MEDIUM | Detects SQL comment characters | `admin'--` |
| 5 | Stacked Query Attack | 🔴 CRITICAL | Detects stacked destructive queries | `'; DROP TABLE users --` |
| 6 | String Concatenation Attack | 🟡 MEDIUM | Detects obfuscation via string functions | `CONCAT(CHAR(72),CHAR(101))` |
| 7 | Time-Based Blind SQLi | 🔴 HIGH | Detects time-delay blind injection | `' OR SLEEP(5) --` |
| 8 | Error-Based SQLi | 🔴 HIGH | Detects XML/error-based extraction | `' AND EXTRACTVALUE(1,1) --` |
| 9 | Schema Enumeration | 🔴 CRITICAL | Detects database schema discovery | `INFORMATION_SCHEMA.TABLES` |
| 10 | Hex-Encoded Payload | 🟡 MEDIUM | Detects hex-encoded comparisons | `0x41424344 = ...` |
| 11 | Suspicious SQL Keyword | 🔴 HIGH | Detects full SQL statements in input | `SELECT * FROM users` |
| 12 | Quote-Based Probing | 🟢 LOW | Detects trailing quotes (recon) | `admin'` |

### Protected Endpoints

The WAF only inspects requests to these endpoints:

- `/vuln/login`
- `/vuln/search`
- `/secure/login`
- `/secure/search`

### WAF Operating Modes

| Mode | Behavior |
|---|---|
| **BLOCK** | Detects attack → logs it → returns `403 Forbidden` (request never reaches the application) |
| **LOG** | Detects attack → logs it → allows the request through (for monitoring without disruption) |

---

## API Reference

### `POST /api/waf/toggle`

Toggle the WAF on or off.

**Request:** No body required.

**Response:**
```json
{
  "enabled": true,
  "mode": "BLOCK"
}
```

---

### `POST /api/waf/mode`

Switch the WAF operating mode.

**Request:**
```json
{
  "mode": "LOG"
}
```

**Response:**
```json
{
  "enabled": true,
  "mode": "LOG"
}
```

---

### `GET /api/waf/status`

Get the current WAF status.

**Response:**
```json
{
  "enabled": true,
  "mode": "BLOCK"
}
```

---

### `POST /api/waf/clear-logs`

Clear all entries from the attack logs table.

**Response:**
```json
{
  "status": "cleared"
}
```

---

### `POST /api/test-payload`

Test a payload against the WAF detection rules without making a live request.

**Request:**
```json
{
  "payload": "' OR '1'='1"
}
```

**Response (Detected):**
```json
{
  "detected": true,
  "name": "Tautology Attack (OR-based)",
  "severity": "HIGH",
  "description": "Detects OR/AND based tautologies like ' OR '1'='1"
}
```

**Response (Safe):**
```json
{
  "detected": false
}
```

---

## Database Schema

The application uses SQLite with three tables:

### `users`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY, AUTOINCREMENT | User ID |
| `username` | TEXT | NOT NULL, UNIQUE | Login username |
| `password` | TEXT | NOT NULL | SHA-256 hashed password |
| `email` | TEXT | — | User email address |
| `role` | TEXT | DEFAULT 'user' | Role: admin, user, moderator |

### `products`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY, AUTOINCREMENT | Product ID |
| `name` | TEXT | NOT NULL | Product name |
| `description` | TEXT | — | Product description |
| `price` | REAL | — | Product price |
| `category` | TEXT | — | Product category |
| `stock` | INTEGER | DEFAULT 0 | Stock quantity |

### `attack_logs`

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY, AUTOINCREMENT | Log entry ID |
| `timestamp` | TEXT | NOT NULL | Detection timestamp |
| `source_ip` | TEXT | — | Attacker's IP address |
| `target_endpoint` | TEXT | — | Targeted URL path |
| `method` | TEXT | — | HTTP method (GET/POST) |
| `payload` | TEXT | — | The malicious payload |
| `attack_type` | TEXT | — | Matched pattern name |
| `action_taken` | TEXT | DEFAULT 'BLOCKED' | Action taken (BLOCKED/LOGGED) |
| `severity` | TEXT | DEFAULT 'HIGH' | Severity level |

---

## How It Works

### 1. Vulnerable Route — String Concatenation (❌ Insecure)

```python
# vuln_routes.py — VULNERABLE
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
result = conn.execute(query).fetchone()
```

An attacker can input `' OR '1'='1' --` as the username, which transforms the query into:

```sql
SELECT * FROM users WHERE username = '' OR '1'='1' --' AND password = ''
```

This always evaluates to `TRUE`, bypassing authentication entirely.

### 2. Secure Route — Parameterized Queries (✅ Secure)

```python
# secure_routes.py — SECURE
query = "SELECT * FROM users WHERE username = ? AND password = ?"
result = conn.execute(query, (username, hashed)).fetchone()
```

The `?` placeholders ensure user input is treated as **data**, never as SQL syntax. The database driver handles proper escaping automatically.

### 3. WAF Middleware — Regex Detection

```python
# waf_middleware.py
class WAFMiddleware:
    def __call__(self, environ, start_response):
        # 1. Extract all GET/POST parameter values
        # 2. Test each value against 12 regex patterns
        # 3. If match found → log attack → BLOCK or LOG
```

The middleware sits between the client and Flask, inspecting every request **before** it reaches the application routes.

---

## Example SQL Injection Payloads

Use these on the **vulnerable** routes (`/vuln/login`, `/vuln/search`) to observe attacks in action:

### Authentication Bypass

| Payload (Username field) | Password | Effect |
|---|---|---|
| `' OR '1'='1' --` | (anything) | Bypasses authentication |
| `admin'--` | (anything) | Logs in as admin |
| `' OR ''='` | `' OR ''='` | Tautology-based bypass |

### Data Extraction (Search)

| Payload (Search field) | Effect |
|---|---|
| `' UNION SELECT 1,username,password,email,role,1 FROM users --` | Extracts all user credentials |
| `' UNION ALL SELECT 1,2,3,4,5,6 --` | Tests for column count |
| `' OR 1=1 --` | Returns all products |

### Destructive Attacks

| Payload | Effect |
|---|---|
| `'; DROP TABLE products --` | Attempts to delete the products table |
| `'; DELETE FROM users --` | Attempts to delete all users |

### Blind SQL Injection

| Payload | Effect |
|---|---|
| `' OR SLEEP(5) --` | Time-based blind — causes 5s delay if vulnerable |
| `' AND EXTRACTVALUE(1,1) --` | Error-based extraction |

> **Tip:** After attempting attacks, visit the [WAF Dashboard](http://127.0.0.1:5000/dashboard) to see the logged detections.

---

## Screenshots

### Home Page
The landing page provides an overview of all system components with navigation cards for the vulnerable app, secure app, WAF dashboard, and payload tester.

### WAF Dashboard
Real-time monitoring interface showing:
- Total attacks detected and severity breakdown (Critical, High, Medium, Low)
- Unique source IPs
- Attack type distribution with progress bars
- Detailed attack log table with timestamp, IP, endpoint, payload, and severity

### Payload Tester
Interactive testing interface with:
- Text area for custom payload input
- Quick-test chips with common SQLi payloads
- Real-time analysis results showing detection status, attack type, and severity
- Complete list of all 12 detection patterns

---

## Technologies Used

| Technology | Purpose |
|---|---|
| **Python 3** | Backend programming language |
| **Flask 3.0** | Web application framework |
| **Werkzeug 3.0** | WSGI toolkit and utilities |
| **SQLite** | Embedded relational database |
| **Jinja2** | HTML template engine (bundled with Flask) |
| **HTML5 / CSS3** | Frontend structure and styling |
| **JavaScript (Vanilla)** | Frontend interactivity and API calls |
| **Regular Expressions** | WAF pattern matching for SQLi detection |

---

## Key Files Reference

| File | Lines | Description |
|---|---|---|
| [`app.py`](app.py) | 151 | Main application — route registration, WAF setup, dashboard & API endpoints |
| [`database.py`](database.py) | 114 | Database schema, connection management, seed data, password hashing |
| [`vuln_routes.py`](vuln_routes.py) | 91 | Vulnerable Flask blueprint with string-concatenated SQL queries |
| [`secure_routes.py`](secure_routes.py) | 87 | Secure Flask blueprint with parameterized queries |
| [`waf_middleware.py`](waf_middleware.py) | 224 | WSGI middleware with 12 regex detection patterns and attack logging |

---

## Security Disclaimer

This project is designed **exclusively for educational and research purposes**. The vulnerable routes intentionally contain security flaws to demonstrate:

- How SQL injection attacks work
- Why string concatenation in SQL is dangerous
- How parameterized queries prevent injection
- How a WAF can detect and block attacks at the middleware level

**Do NOT:**
- Deploy this application on a public-facing server
- Use the vulnerable code patterns in production applications
- Use the techniques demonstrated here for unauthorized testing

---

## License

This project is provided for educational purposes. Use responsibly.
