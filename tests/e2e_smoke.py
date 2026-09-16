#!/usr/bin/env python3
"""End-to-end smoke test: login, submit expense, verify DB record.

Usage:
  Set DB env vars (MYSQL_*) and ensure the Flask server is running at BASE_URL.
  Optional:
    - E2E_KEEP_DATA=1 to keep test data
    - E2E_TIMEOUT=20 to set HTTP timeout seconds
"""
import os
import re
import sys
import time
from datetime import date

import bcrypt
import mysql.connector
import requests


BASE_URL = os.environ.get('BASE_URL', 'http://127.0.0.1:5001')
E2E_TIMEOUT = int(os.environ.get('E2E_TIMEOUT', '20'))


def env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return str(value).strip().lower() in {'1', 'true', 'yes', 'y', 'on'}


def extract_csrf(html):
    match = re.search(r'name=["\']csrf_token["\']\s+value=["\']([^"\']+)["\']', html)
    if match:
        return match.group(1)
    meta = re.search(r'<meta name=["\']csrf-token["\']\s+content=["\']([^"\']+)["\']', html)
    return meta.group(1) if meta else None


def extract_alerts(html):
    alerts = []
    for match in re.finditer(r'<div class="alert[^\"]*">(.*?)</div>', html, flags=re.S | re.I):
        text = re.sub(r'<[^>]+>', ' ', match.group(1))
        text = ' '.join(text.split())
        if text:
            alerts.append(text)
    return alerts


def get_db_conn():
    return mysql.connector.connect(
        host=os.environ.get('MYSQL_HOST', 'localhost'),
        user=os.environ.get('MYSQL_USER', 'root'),
        password=os.environ.get('MYSQL_PASSWORD', ''),
        database=os.environ.get('MYSQL_DB', 'expense_management_db'),
    )


def ensure_expense_schema(conn):
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT COUNT(*) AS cnt FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'expenses' AND COLUMN_NAME = 'line_manager_id'",
        (conn.database,),
    )
    if cur.fetchone().get('cnt', 0) == 0:
        cur.execute("ALTER TABLE expenses ADD COLUMN line_manager_id INT NULL AFTER project_id")
        cur.execute("ALTER TABLE expenses ADD INDEX idx_line_manager_id (line_manager_id)")
        conn.commit()


def ensure_test_user(conn, email, password):
    cur = conn.cursor(dictionary=True)
    cur.execute('SELECT id FROM users WHERE email = %s LIMIT 1', (email,))
    row = cur.fetchone()
    if row:
        return row['id'], False

    rounds = int(os.environ.get('BCRYPT_ROUNDS', '12'))
    pw_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=rounds)).decode('utf-8')
    cur.execute(
        """
        INSERT INTO users (username, surname, email, password, role, is_active, status, department, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
        """,
        ('e2e_test', 'Tester', email, pw_hash, 'employee', True, 'active', 'QA'),
    )
    conn.commit()
    return cur.lastrowid, True


def ensure_line_manager(conn):
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT COUNT(*) AS cnt FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = %s AND TABLE_NAME = 'users' AND COLUMN_NAME = 'line_manager_id'",
        (conn.database,),
    )
    if cur.fetchone().get('cnt', 0) == 0:
        cur.execute("ALTER TABLE users ADD COLUMN line_manager_id INT NULL")
        cur.execute("ALTER TABLE users ADD INDEX idx_users_line_manager_id (line_manager_id)")

    manager_email = os.environ.get('E2E_MANAGER_EMAIL', 'e2e.manager@example.com')
    cur.execute('SELECT id FROM users WHERE email = %s LIMIT 1', (manager_email,))
    row = cur.fetchone()
    if row:
        return row['id'], False

    rounds = int(os.environ.get('BCRYPT_ROUNDS', '12'))
    pw_hash = bcrypt.hashpw('LineManager123!'.encode('utf-8'), bcrypt.gensalt(rounds=rounds)).decode('utf-8')
    cur.execute(
        """
        INSERT INTO users (username, surname, email, password, role, is_active, status, department, created_at)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, NOW())
        """,
        ('e2e_manager', 'Manager', manager_email, pw_hash, 'line_manager', True, 'active', 'QA'),
    )
    conn.commit()
    return cur.lastrowid, True


def ensure_category(conn):
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT id FROM expense_categories WHERE category_name = %s LIMIT 1", ('E2E General',))
    row = cur.fetchone()
    if row:
        return row['id'], False

    cur.execute(
        """
        INSERT INTO expense_categories (category_name, description, requires_project, status)
        VALUES (%s, %s, %s, 'active')
        """,
        ('E2E General', 'E2E fallback category', 0),
    )
    conn.commit()
    return cur.lastrowid, True


def run():
    keep_data = env_flag('E2E_KEEP_DATA', False)
    test_email = os.environ.get('E2E_TEST_EMAIL', 'e2e.test+ci@example.com')
    test_password = os.environ.get('E2E_TEST_PASSWORD', 'TestPass123!')

    try:
        conn = get_db_conn()
    except Exception as exc:
        print(f'DB connection failed: {exc}')
        return 2

    user_id, created_user = ensure_test_user(conn, test_email, test_password)
    ensure_expense_schema(conn)
    manager_id, created_manager = ensure_line_manager(conn)
    category_id, created_category = ensure_category(conn)

    cur = conn.cursor()
    cur.execute('UPDATE users SET line_manager_id = %s WHERE id = %s', (manager_id, user_id))
    conn.commit()

    session = requests.Session()
    login_page = session.get(f"{BASE_URL}/login", timeout=E2E_TIMEOUT)
    login_token = extract_csrf(login_page.text)
    if not login_token:
        print('Login CSRF token not found')
        return 3

    login = session.post(
        f"{BASE_URL}/login",
        data={'email': test_email, 'password': test_password, 'csrf_token': login_token},
        allow_redirects=True,
        timeout=E2E_TIMEOUT,
    )
    if login.status_code not in (200, 302):
        print(f'Login failed with status {login.status_code}')
        return 4
    if login.url.endswith('/login'):
        alerts = extract_alerts(login.text)
        print('Login failed. Alerts:', alerts or 'No alerts')
        return 4

    expense_page = session.get(f"{BASE_URL}/expenses/new", timeout=E2E_TIMEOUT)
    expense_token = extract_csrf(expense_page.text)
    if not expense_token:
        print('Expense CSRF token not found')
        return 5

    title = f'E2E Test {int(time.time())}'
    payload = {
        'title': title,
        'description': 'End-to-end smoke test expense',
        'amount': '12.34',
        'category_id': str(category_id),
        'expense_date': date.today().isoformat(),
        'project_id': '',
        'accuracy': 'on',
        'csrf_token': expense_token,
    }

    try:
        expense_post = session.post(
            f"{BASE_URL}/expenses/new",
            data=payload,
            allow_redirects=True,
            timeout=E2E_TIMEOUT,
        )
    except requests.exceptions.ReadTimeout:
        print('Expense submission timed out. Check SMTP settings or try disabling email for tests.')
        return 6

    if expense_post.status_code not in (200, 302):
        print(f'Expense submission failed with status {expense_post.status_code}')
        return 6

    # Verify DB record exists
    conn.close()
    conn = get_db_conn()
    cur = conn.cursor(dictionary=True)
    cur.execute(
        "SELECT id, title FROM expenses WHERE user_id = %s AND title = %s ORDER BY id DESC LIMIT 1",
        (user_id, title),
    )
    exp = cur.fetchone()
    if not exp:
        cur.execute(
            "SELECT action, resource, details, timestamp FROM audit_logs WHERE action = 'CREATE_ERROR' ORDER BY timestamp DESC LIMIT 1"
        )
        err = cur.fetchone()
        print('Expense not found in DB after submission. Latest audit error:', err)
        return 7

    print(f"E2E: expense created id={exp['id']} title={exp['title']}")

    if keep_data:
        conn.close()
        return 0

    # Cleanup test artifacts
    cur.execute('DELETE FROM receipts WHERE expense_id = %s', (exp['id'],))
    cur.execute('DELETE FROM expenses WHERE id = %s', (exp['id'],))
    if created_user:
        cur.execute('DELETE FROM users WHERE id = %s', (user_id,))
    if created_manager:
        cur.execute('DELETE FROM users WHERE id = %s', (manager_id,))
    if created_category:
        cur.execute('DELETE FROM expense_categories WHERE id = %s', (category_id,))
    conn.commit()
    conn.close()
    print('E2E: cleanup complete')
    return 0


if __name__ == '__main__':
    sys.exit(run())
