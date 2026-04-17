"""
secure_routes.py - Secure Routes Using Parameterized Queries
These routes demonstrate the correct way to interact with a database,
using parameterized queries that prevent SQL injection.
"""

from flask import Blueprint, request, render_template, redirect, url_for, session, flash
from database import get_db_connection, hash_password

secure_bp = Blueprint('secure', __name__, url_prefix='/secure')


# ──────────────────────────────────────────────
# SECURE LOGIN (Parameterized Queries)
# ──────────────────────────────────────────────
@secure_bp.route('/login', methods=['GET', 'POST'])
def login():
    error = None

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        hashed   = hash_password(password)

        # ✅ SECURE: Using parameterized query with placeholders
        query = "SELECT * FROM users WHERE username = ? AND password = ?"

        try:
            conn = get_db_connection()
            result = conn.execute(query, (username, hashed)).fetchone()
            conn.close()

            if result:
                session['user'] = result['username']
                session['role'] = result['role']
                flash(f'Logged in as {result["username"]} (role: {result["role"]})', 'success')
                return redirect(url_for('secure.dashboard'))
            else:
                error = 'Invalid credentials.'
        except Exception as e:
            error = f'An error occurred. Please try again.'

    return render_template('secure_login.html', error=error)


# ──────────────────────────────────────────────
# SECURE SEARCH (Parameterized Queries)
# ──────────────────────────────────────────────
@secure_bp.route('/search', methods=['GET', 'POST'])
def search():
    results = []
    error = None
    search_term = request.args.get('q', '') or request.form.get('q', '')

    if search_term:
        # ✅ SECURE: Using parameterized query with placeholders
        query = "SELECT * FROM products WHERE name LIKE ? OR description LIKE ?"
        param = f'%{search_term}%'

        try:
            conn = get_db_connection()
            results = conn.execute(query, (param, param)).fetchall()
            conn.close()
        except Exception as e:
            error = 'An error occurred. Please try again.'

    return render_template('secure_search.html', results=results,
                           search_term=search_term, error=error)


# ──────────────────────────────────────────────
# SECURE DASHBOARD (after login)
# ──────────────────────────────────────────────
@secure_bp.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect(url_for('secure.login'))
    return render_template('secure_dashboard.html',
                           username=session.get('user'),
                           role=session.get('role'))


@secure_bp.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('secure.login'))
