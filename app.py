"""
app.py - Main Flask Application
SQL Injection Detection System
Combines vulnerable routes, secure routes, WAF middleware, and a monitoring dashboard.
"""

from flask import Flask, render_template, request, jsonify
from database import init_db, get_db_connection
from waf_middleware import WAFMiddleware, check_payload, SQL_INJECTION_PATTERNS
from vuln_routes import vuln_bp
from secure_routes import secure_bp

# ── Initialize Flask ──
app = Flask(__name__)
app.secret_key = 'sqli-detection-demo-secret-key-2024'

# ── Register Blueprints ──
app.register_blueprint(vuln_bp)
app.register_blueprint(secure_bp)

# ── Apply WAF Middleware ──
waf = WAFMiddleware(app.wsgi_app, mode='BLOCK')
app.wsgi_app = waf


# ──────────────────────────────────────────────
# HOME PAGE
# ──────────────────────────────────────────────
@app.route('/')
def home():
    return render_template('home.html')


# ──────────────────────────────────────────────
# WAF DASHBOARD
# ──────────────────────────────────────────────
@app.route('/dashboard')
def dashboard():
    conn = get_db_connection()

    # Fetch attack logs
    logs = conn.execute(
        'SELECT * FROM attack_logs ORDER BY timestamp DESC LIMIT 100'
    ).fetchall()

    # Statistics
    total_attacks = conn.execute('SELECT COUNT(*) FROM attack_logs').fetchone()[0]
    critical = conn.execute("SELECT COUNT(*) FROM attack_logs WHERE severity = 'CRITICAL'").fetchone()[0]
    high = conn.execute("SELECT COUNT(*) FROM attack_logs WHERE severity = 'HIGH'").fetchone()[0]
    medium = conn.execute("SELECT COUNT(*) FROM attack_logs WHERE severity = 'MEDIUM'").fetchone()[0]
    low = conn.execute("SELECT COUNT(*) FROM attack_logs WHERE severity = 'LOW'").fetchone()[0]

    # Unique IPs
    unique_ips = conn.execute('SELECT COUNT(DISTINCT source_ip) FROM attack_logs').fetchone()[0]

    # Attack types breakdown
    attack_types = conn.execute(
        'SELECT attack_type, COUNT(*) as count FROM attack_logs GROUP BY attack_type ORDER BY count DESC'
    ).fetchall()

    conn.close()

    stats = {
        'total': total_attacks,
        'critical': critical,
        'high': high,
        'medium': medium,
        'low': low,
        'unique_ips': unique_ips,
    }

    return render_template('dashboard.html', logs=logs, stats=stats, attack_types=attack_types)


# ──────────────────────────────────────────────
# WAF CONTROL API
# ──────────────────────────────────────────────
@app.route('/api/waf/toggle', methods=['POST'])
def toggle_waf():
    """Toggle WAF on/off."""
    waf.enabled = not waf.enabled
    return jsonify({'enabled': waf.enabled, 'mode': waf.mode})


@app.route('/api/waf/mode', methods=['POST'])
def set_waf_mode():
    """Switch WAF mode between BLOCK and LOG."""
    new_mode = request.json.get('mode', 'BLOCK')
    if new_mode in ('BLOCK', 'LOG'):
        waf.mode = new_mode
    return jsonify({'enabled': waf.enabled, 'mode': waf.mode})


@app.route('/api/waf/status')
def waf_status():
    """Get current WAF status."""
    return jsonify({'enabled': waf.enabled, 'mode': waf.mode})


@app.route('/api/waf/clear-logs', methods=['POST'])
def clear_logs():
    """Clear all attack logs."""
    conn = get_db_connection()
    conn.execute('DELETE FROM attack_logs')
    conn.commit()
    conn.close()
    return jsonify({'status': 'cleared'})


# ──────────────────────────────────────────────
# PAYLOAD TESTER
# ──────────────────────────────────────────────
@app.route('/tester')
def tester():
    return render_template('tester.html', patterns=SQL_INJECTION_PATTERNS)


@app.route('/api/test-payload', methods=['POST'])
def test_payload():
    """Test a payload against the WAF rules without making a real request."""
    payload = request.json.get('payload', '')
    result = check_payload(payload)
    if result:
        return jsonify({
            'detected': True,
            'name': result['name'],
            'severity': result['severity'],
            'description': result['description'],
        })
    return jsonify({'detected': False})


# ──────────────────────────────────────────────
# ENTRY POINT
# ──────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    print("\n" + "=" * 60)
    print("  SQL INJECTION DETECTION SYSTEM")
    print("  http://127.0.0.1:5000")
    print("=" * 60)
    print("  [Home]       http://127.0.0.1:5000/")
    print("  [Vuln Login] http://127.0.0.1:5000/vuln/login")
    print("  [Vuln Search]http://127.0.0.1:5000/vuln/search")
    print("  [Safe Login] http://127.0.0.1:5000/secure/login")
    print("  [Safe Search]http://127.0.0.1:5000/secure/search")
    print("  [Dashboard]  http://127.0.0.1:5000/dashboard")
    print("  [Tester]     http://127.0.0.1:5000/tester")
    print("=" * 60 + "\n")
    app.run(debug=True, port=5000)
