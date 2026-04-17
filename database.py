"""
database.py - Database Initialization and Connection Management
Creates and seeds an SQLite database with sample users and products.
"""

import sqlite3
import os
import hashlib

DATABASE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'database.db')


def get_db_connection():
    """Return a new database connection."""
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize the database with tables and seed data."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # ── Users table ──
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    ''')

    # ── Products table ──
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT,
            price REAL,
            category TEXT,
            stock INTEGER DEFAULT 0
        )
    ''')

    # ── Attack logs table (for the WAF dashboard) ──
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS attack_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source_ip TEXT,
            target_endpoint TEXT,
            method TEXT,
            payload TEXT,
            attack_type TEXT,
            action_taken TEXT DEFAULT 'BLOCKED',
            severity TEXT DEFAULT 'HIGH'
        )
    ''')

    # ── Seed users ──
    seed_users = [
        ('admin', hash_password('admin123'), 'admin@example.com', 'admin'),
        ('john',  hash_password('password'), 'john@example.com',  'user'),
        ('jane',  hash_password('jane2024'), 'jane@example.com',  'user'),
        ('bob',   hash_password('bob_pass'), 'bob@example.com',   'user'),
        ('alice', hash_password('alice99'),  'alice@example.com',  'moderator'),
    ]
    for user in seed_users:
        try:
            cursor.execute(
                'INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)',
                user
            )
        except sqlite3.IntegrityError:
            pass  # Already exists

    # ── Seed products ──
    seed_products = [
        ('Laptop Pro 15',      'High-performance laptop with 16GB RAM',          1299.99, 'Electronics',  25),
        ('Wireless Mouse',     'Ergonomic wireless mouse with USB receiver',       29.99, 'Electronics',  150),
        ('Mechanical Keyboard','RGB mechanical keyboard with Cherry MX switches',  89.99, 'Electronics',  75),
        ('USB-C Hub',          '7-in-1 USB-C hub with HDMI and Ethernet',          49.99, 'Accessories',  200),
        ('Monitor 27"',        '4K IPS monitor with HDR support',                 449.99, 'Electronics',  30),
        ('Webcam HD',          '1080p webcam with built-in microphone',            59.99, 'Electronics',  100),
        ('Desk Lamp',          'LED desk lamp with adjustable brightness',          34.99, 'Office',       80),
        ('Notebook Pack',      'Pack of 3 premium ruled notebooks',                12.99, 'Office',       300),
        ('Standing Desk',      'Electric height-adjustable standing desk',        599.99, 'Furniture',    15),
        ('Office Chair',       'Ergonomic office chair with lumbar support',       349.99, 'Furniture',    20),
    ]
    for product in seed_products:
        try:
            cursor.execute(
                'INSERT INTO products (name, description, price, category, stock) VALUES (?, ?, ?, ?, ?)',
                product
            )
        except sqlite3.IntegrityError:
            pass

    conn.commit()
    conn.close()
    print(f"[+] Database initialized at {DATABASE_PATH}")


def hash_password(password: str) -> str:
    """Simple SHA-256 hash for demonstration purposes."""
    return hashlib.sha256(password.encode()).hexdigest()


if __name__ == '__main__':
    init_db()
