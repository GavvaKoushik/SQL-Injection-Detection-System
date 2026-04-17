"""
waf_middleware.py - Web Application Firewall (WAF) Middleware
Intercepts incoming HTTP requests to detect and block SQL injection attacks.
Uses pattern-matching with regular expressions against known SQLi payloads.
"""

import re
from datetime import datetime
from database import get_db_connection

# ──────────────────────────────────────────────
# SQL INJECTION DETECTION PATTERNS
# ──────────────────────────────────────────────

SQL_INJECTION_PATTERNS = [
    # ── Tautology-based attacks ──
    {
        'name': 'Tautology Attack (OR-based)',
        'pattern': r"(?i)('\s*(OR|AND)\s*'?\d*\s*'?\s*=\s*'?\d*)",
        'severity': 'HIGH',
        'description': "Detects OR/AND based tautologies like ' OR '1'='1"
    },
    {
        'name': 'Tautology Attack (Always True)',
        'pattern': r"(?i)(OR\s+1\s*=\s*1|OR\s+true|OR\s+'[^']*'\s*=\s*'[^']*')",
        'severity': 'HIGH',
        'description': "Detects always-true conditions"
    },

    # ── UNION-based attacks ──
    {
        'name': 'UNION SELECT Attack',
        'pattern': r"(?i)(UNION\s+(ALL\s+)?SELECT)",
        'severity': 'CRITICAL',
        'description': "Detects UNION SELECT injection for data extraction"
    },

    # ── Comment-based attacks ──
    {
        'name': 'SQL Comment Injection',
        'pattern': r"(--\s|#|/\*)",
        'severity': 'MEDIUM',
        'description': "Detects SQL comment characters used to truncate queries"
    },

    # ── Stacked queries ──
    {
        'name': 'Stacked Query Attack',
        'pattern': r"(?i)(;\s*(DROP|DELETE|INSERT|UPDATE|ALTER|CREATE|EXEC|EXECUTE))",
        'severity': 'CRITICAL',
        'description': "Detects stacked queries attempting destructive operations"
    },

    # ── String manipulation ──
    {
        'name': 'String Concatenation Attack',
        'pattern': r"(?i)(CONCAT\s*\(|CHAR\s*\(|CHR\s*\(|ASCII\s*\()",
        'severity': 'MEDIUM',
        'description': "Detects use of string functions to obfuscate payloads"
    },

    # ── Time-based blind SQLi ──
    {
        'name': 'Time-Based Blind SQLi',
        'pattern': r"(?i)(SLEEP\s*\(|BENCHMARK\s*\(|WAITFOR\s+DELAY|pg_sleep)",
        'severity': 'HIGH',
        'description': "Detects time-delay functions used in blind SQLi"
    },

    # ── Error-based SQLi ──
    {
        'name': 'Error-Based SQLi',
        'pattern': r"(?i)(EXTRACTVALUE\s*\(|UPDATEXML\s*\(|XMLTYPE\s*\()",
        'severity': 'HIGH',
        'description': "Detects XML/error-based extraction techniques"
    },

    # ── Information schema access ──
    {
        'name': 'Schema Enumeration',
        'pattern': r"(?i)(INFORMATION_SCHEMA|SYSOBJECTS|SYS\.TABLES|pg_catalog)",
        'severity': 'CRITICAL',
        'description': "Detects attempts to enumerate database schema"
    },

    # ── Hex / encoded payloads ──
    {
        'name': 'Hex-Encoded Payload',
        'pattern': r"(?i)(0x[0-9a-fA-F]+\s*(=|LIKE|>|<))",
        'severity': 'MEDIUM',
        'description': "Detects hexadecimal-encoded comparison payloads"
    },

    # ── Batch SQL keywords in input ──
    {
        'name': 'Suspicious SQL Keyword',
        'pattern': r"(?i)\b(SELECT\s+.+\s+FROM|DROP\s+TABLE|INSERT\s+INTO|DELETE\s+FROM|UPDATE\s+.+\s+SET)\b",
        'severity': 'HIGH',
        'description': "Detects full SQL statements embedded in user input"
    },

    # ── Single-quote based probing ──
    {
        'name': 'Quote-Based Probing',
        'pattern': r"(';\s*$|'\s*$|''\s*$)",
        'severity': 'LOW',
        'description': "Detects trailing quotes that may indicate probing"
    },
]

# ── Endpoints that the WAF should protect ──
PROTECTED_ENDPOINTS = [
    '/vuln/login',
    '/vuln/search',
    '/secure/login',
    '/secure/search',
]


class WAFMiddleware:
    """
    Flask middleware that inspects incoming requests for SQL injection patterns.
    Can operate in two modes:
      - BLOCK: Actively blocks the request and returns a 403.
      - LOG:   Logs the attack but allows the request through.
    """

    def __init__(self, app, mode='BLOCK'):
        self.app = app
        self.mode = mode  # 'BLOCK' or 'LOG'
        self.enabled = True

    def __call__(self, environ, start_response):
        from flask import Request
        request = Request(environ)

        if self.enabled and self._is_protected(request.path):
            # Collect all input values to inspect
            values_to_check = []

            # GET parameters
            for val in request.args.values():
                values_to_check.append(val)

            # POST form data
            if request.method == 'POST':
                for val in request.form.values():
                    values_to_check.append(val)

            # Check each value against patterns
            for value in values_to_check:
                detection = self._detect_sqli(value)
                if detection:
                    self._log_attack(
                        source_ip=request.remote_addr or '127.0.0.1',
                        endpoint=request.path,
                        method=request.method,
                        payload=value,
                        attack_type=detection['name'],
                        severity=detection['severity']
                    )
                    if self.mode == 'BLOCK':
                        # Return 403 Forbidden
                        response_body = b'403 Forbidden - SQL Injection Detected'
                        start_response('403 Forbidden', [
                            ('Content-Type', 'text/plain'),
                            ('Content-Length', str(len(response_body)))
                        ])
                        return [response_body]

        return self.app(environ, start_response)

    def _is_protected(self, path: str) -> bool:
        """Check if the request path is a protected endpoint."""
        for endpoint in PROTECTED_ENDPOINTS:
            if path.startswith(endpoint):
                return True
        return False

    @staticmethod
    def _detect_sqli(value: str) -> dict | None:
        """
        Test a value against all SQL injection patterns.
        Returns the first matching pattern dict or None.
        """
        if not value:
            return None
        for rule in SQL_INJECTION_PATTERNS:
            if re.search(rule['pattern'], value):
                return rule
        return None

    @staticmethod
    def _log_attack(source_ip, endpoint, method, payload, attack_type, severity):
        """Log a detected attack into the database."""
        try:
            conn = get_db_connection()
            conn.execute(
                '''INSERT INTO attack_logs
                   (timestamp, source_ip, target_endpoint, method, payload, attack_type, action_taken, severity)
                   VALUES (?, ?, ?, ?, ?, ?, 'BLOCKED', ?)''',
                (
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                    source_ip,
                    endpoint,
                    method,
                    payload,
                    attack_type,
                    severity,
                )
            )
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"[WAF] Error logging attack: {e}")


def check_payload(value: str) -> dict | None:
    """
    Standalone helper to check a single payload for SQL injection.
    Returns pattern info dict if detected, else None.
    """
    return WAFMiddleware._detect_sqli(value)
