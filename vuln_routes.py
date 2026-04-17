"""
vuln_routes.py - Intentionally Vulnerable Routes
These routes demonstrate SQL injection vulnerabilities by directly
concatenating user input into SQL queries. 
⚠️  FOR EDUCATIONAL PURPOSES ONLY – NEVER USE IN PRODUCTION.
"""

from flask import Blueprint, request, render_template, redirect, url_for, session, flash
from database import get_db_connection

vuln_bp = Blueprint('vuln', __name__, url_prefix='/vuln')


# ──────────────────────────────────────────────
# VULNERABLE LOGIN
# ──────────────────────────────────────────────
@vuln_bp.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    query_used = None

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # ⚠️ VULNERABLE: Direct string concatenation in SQL query
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        query_used = query

        try:
            conn = get_db_connection()
            result = conn.execute(query).fetchone()
            conn.close()

            if result:
                session['user'] = result['username']
                session['role'] = result['role']
                flash(f'Logged in as {result["username"]} (role: {result["role"]})', 'success')
                return redirect(url_for('vuln.dashboard'))
            else:
                error = 'Invalid credentials.'
        except Exception as e:
            error = f'Database error: {str(e)}'

    return render_template('vuln_login.html', error=error, query_used=query_used)


# ──────────────────────────────────────────────
# VULNERABLE SEARCH
# ──────────────────────────────────────────────
@vuln_bp.route('/search', methods=['GET', 'POST'])
def search():
    results = []
    query_used = None
    error = None

    search_term = request.args.get('q', '') or request.form.get('q', '')

    if search_term:
        # ⚠️ VULNERABLE: Direct string concatenation
        query = f"SELECT * FROM products WHERE name LIKE '%{search_term}%' OR description LIKE '%{search_term}%'"
        query_used = query

        try:
            conn = get_db_connection()
            results = conn.execute(query).fetchall()
            conn.close()
        except Exception as e:
            error = f'Database error: {str(e)}'

    return render_template('vuln_search.html', results=results, query_used=query_used,
                           search_term=search_term, error=error)


# ──────────────────────────────────────────────
# VULNERABLE DASHBOARD (after login)
# ──────────────────────────────────────────────
@vuln_bp.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('vuln.login'))
    return render_template('vuln_dashboard.html',
                           username=session.get('user'),
                           role=session.get('role'))


@vuln_bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('vuln.login'))
