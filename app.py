"""
Expense Management System - Security and Privacy by Design Implementation
A multi-role web application for secure expense management
"""

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash, g, send_file, has_request_context
from flask_mysqldb import MySQL
from werkzeug.security import check_password_hash as legacy_check_password_hash
from werkzeug.utils import secure_filename
from datetime import datetime, timedelta
from functools import wraps
from uuid import uuid4
from logging.handlers import TimedRotatingFileHandler
import MySQLdb.cursors
import re
import logging
import json
import smtplib
import html
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from itsdangerous import URLSafeTimedSerializer, BadData, SignatureExpired
import os
import glob
import bcrypt
import secrets
import hmac
import hashlib
import mimetypes
import time
from email.message import EmailMessage
from email.utils import formataddr, parseaddr

load_dotenv(os.path.join(os.path.dirname(__file__), '.env'))

def env_flag(name, default=False):
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    return str(raw_value).strip().lower() in {'1', 'true', 'yes', 'on'}


def load_fernet_key():
    configured_key = (os.environ.get('ENCRYPTION_KEY') or '').strip()
    if configured_key:
        candidate = configured_key.encode('utf-8')
        try:
            Fernet(candidate)
            return candidate
        except Exception:
            logging.getLogger(__name__).warning('Invalid ENCRYPTION_KEY detected. Generating a temporary runtime key.')

    generated_key = Fernet.generate_key()
    logging.getLogger(__name__).warning('ENCRYPTION_KEY not set. Using temporary runtime key for this process.')
    return generated_key


# Initialize Flask app
app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY') or secrets.token_urlsafe(48)

# MySQL Configuration
app.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER'] = os.environ.get('MYSQL_USER', 'root')
app.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD', '')
app.config['MYSQL_DB'] = os.environ.get('MYSQL_DB', 'expense_management_db')
app.config['MYSQL_PORT'] = int(os.environ.get('MYSQL_PORT', '3306'))
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'

# Encryption key for sensitive data
ENCRYPTION_KEY = load_fernet_key()
cipher_suite = Fernet(ENCRYPTION_KEY)

mysql = MySQL(app)

ROLE_ALIASES = {
    'employee': 'employee',
    'manager': 'line_manager',
    'line_manager': 'line_manager',
    'line manager': 'line_manager',
    'finance_manager': 'finance_manager',
    'finance manager': 'finance_manager',
    'finance': 'finance_manager',
    'admin': 'administrator',
    'administrator': 'administrator',
    'audit_officer': 'audit_officer',
    'audit officer': 'audit_officer',
    'auditor': 'audit_officer',
}

ROLE_LABELS = {
    'employee': 'Employee',
    'line_manager': 'Line Manager',
    'finance_manager': 'Finance Manager',
    'administrator': 'Administrator',
    'audit_officer': 'Audit Officer',
}

FINANCE_APPROVAL_THRESHOLD = float(os.environ.get('FINANCE_APPROVAL_THRESHOLD', '1000'))
DEFAULT_SESSION_TIMEOUT_MINUTES = int(os.environ.get('SESSION_TIMEOUT_MINUTES', '30'))
BCRYPT_ROUNDS = int(os.environ.get('BCRYPT_ROUNDS', '12'))
MAX_RECEIPT_SIZE_BYTES = int(os.environ.get('MAX_RECEIPT_SIZE_BYTES', str(5 * 1024 * 1024)))
MAX_LOGIN_ATTEMPTS = int(os.environ.get('MAX_LOGIN_ATTEMPTS', '5'))
LOGIN_ATTEMPT_WINDOW_MINUTES = int(os.environ.get('LOGIN_ATTEMPT_WINDOW_MINUTES', '15'))
LOGIN_LOCKOUT_MINUTES = int(os.environ.get('LOGIN_LOCKOUT_MINUTES', '15'))
AUDIT_LOG_RETENTION_DAYS = int(os.environ.get('AUDIT_LOG_RETENTION_DAYS', '365'))
LOGIN_ATTEMPT_RETENTION_DAYS = int(os.environ.get('LOGIN_ATTEMPT_RETENTION_DAYS', '90'))
SESSION_RECORD_RETENTION_DAYS = int(os.environ.get('SESSION_RECORD_RETENTION_DAYS', '30'))
RETENTION_JOB_INTERVAL_MINUTES = int(os.environ.get('RETENTION_JOB_INTERVAL_MINUTES', '360'))
APP_RUNTIME_ENV = (os.environ.get('FLASK_ENV') or 'development').strip().lower()
APP_DEBUG_MODE = env_flag('FLASK_DEBUG', APP_RUNTIME_ENV != 'production')
DEFAULT_ENFORCE_HTTPS = APP_RUNTIME_ENV == 'production' and not APP_DEBUG_MODE
DEFAULT_SECURE_COOKIE = APP_RUNTIME_ENV == 'production' and not APP_DEBUG_MODE
ENFORCE_HTTPS = env_flag('ENFORCE_HTTPS', DEFAULT_ENFORCE_HTTPS)
PASSWORD_RESET_TOKEN_MINUTES = int(os.environ.get('PASSWORD_RESET_TOKEN_MINUTES', '30'))
PASSWORD_RESET_SALT = (os.environ.get('PASSWORD_RESET_SALT') or 'expenseflow-password-reset').strip()
CSRF_FIELD_NAME = 'csrf_token'
CSRF_HEADER_NAME = 'X-CSRF-Token'
ENCRYPTED_FIELD_PREFIX = 'enc::'
ALLOWED_RECEIPT_MIME_TYPES = {
    'application/pdf',
    'image/jpeg',
    'image/png',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
}
ALLOWED_RECEIPT_EXTENSIONS = {'pdf', 'jpg', 'jpeg', 'png', 'doc', 'docx'}
ALLOWED_CHAT_ATTACHMENT_MIME_TYPES = {
    'application/pdf',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-excel',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.ms-powerpoint',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'text/plain',
    'text/csv',
    'image/jpeg',
    'image/png',
    'image/gif',
    'image/webp',
    'audio/mpeg',
    'audio/mp3',
    'audio/wav',
    'audio/x-wav',
    'audio/ogg',
    'audio/webm',
    'audio/mp4',
    'audio/m4a',
    'audio/aac',
    'audio/x-m4a',
    'application/ogg',
    'video/webm',
}
ALLOWED_CHAT_ATTACHMENT_EXTENSIONS = {
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'txt', 'csv',
    'jpg', 'jpeg', 'png', 'gif', 'webp',
    'mp3', 'wav', 'ogg', 'm4a', 'webm',
}
RECEIPT_UPLOAD_ABSOLUTE_DIR = os.path.join(app.instance_path, 'uploads', 'receipts')
LEGACY_RECEIPT_UPLOAD_ABSOLUTE_DIR = os.path.join(app.root_path, 'static', 'uploads', 'receipts')
CHAT_ATTACHMENT_UPLOAD_ABSOLUTE_DIR = os.path.join(app.instance_path, 'uploads', 'chat_attachments')
os.makedirs(RECEIPT_UPLOAD_ABSOLUTE_DIR, exist_ok=True)
os.makedirs(LEGACY_RECEIPT_UPLOAD_ABSOLUTE_DIR, exist_ok=True)
os.makedirs(CHAT_ATTACHMENT_UPLOAD_ABSOLUTE_DIR, exist_ok=True)

app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(minutes=DEFAULT_SESSION_TIMEOUT_MINUTES)
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = os.environ.get('SESSION_COOKIE_SAMESITE', 'Lax')
app.config['SESSION_COOKIE_SECURE'] = env_flag('SESSION_COOKIE_SECURE', DEFAULT_SECURE_COOKIE)
app.config['PREFERRED_URL_SCHEME'] = 'https' if ENFORCE_HTTPS else 'http'
app.config['MAX_CONTENT_LENGTH'] = MAX_RECEIPT_SIZE_BYTES

MAIL_SERVER = (os.environ.get('MAIL_SERVER') or '').strip()
MAIL_PORT = int(os.environ.get('MAIL_PORT', '587'))
MAIL_USE_TLS = env_flag('MAIL_USE_TLS', True)
MAIL_USERNAME = (os.environ.get('MAIL_USERNAME') or '').strip()
MAIL_PASSWORD = os.environ.get('MAIL_PASSWORD', '')
MAIL_DEFAULT_SENDER = (os.environ.get('MAIL_DEFAULT_SENDER') or '').strip()
ADMIN_NOTIFICATION_EMAIL = (os.environ.get('ADMIN_NOTIFICATION_EMAIL') or '').strip()
MAIL_TIMEOUT_SECONDS = int(os.environ.get('MAIL_TIMEOUT_SECONDS', '20'))
SYSTEM_NAME = (os.environ.get('SYSTEM_NAME') or 'ExpenseFlow').strip() or 'ExpenseFlow'
SYSTEM_PORTAL_URL = (os.environ.get('SYSTEM_PORTAL_URL') or '').strip()
SYSTEM_PORTAL_FALLBACK_URL = (os.environ.get('SYSTEM_PORTAL_FALLBACK_URL') or 'http://127.0.0.1:5001').strip()

EMAIL_THEME = {
    'background': '#071829',
    'panel': '#10253d',
    'panel_soft': '#15324f',
    'panel_ink': '#0b1d31',
    'primary': '#2894d8',
    'primary_dark': '#0f3f64',
    'accent': '#56d7ff',
    'text': '#e6f2ff',
    'muted': '#a6bfd7',
    'label': '#8eb1d1',
    'border': '#2e4f6c',
}

SUSPICIOUS_AUDIT_ACTIONS = (
    'LOGIN_FAILED',
    'LOGIN_BLOCKED',
    'CREATE_ERROR',
    'DEACTIVATE_USER',
    'DELETE_USER',
)
AUDIT_ATTENDANCE_SCHEMA_READY = False
PROJECT_GOVERNANCE_SCHEMA_READY = False
MESSAGING_SCHEMA_READY = False
LAST_RETENTION_JOB_RUN_AT = None
SENSITIVE_AUDIT_PATTERNS = [
    re.compile(r'(?i)(password|pass|token|secret|authorization|session)\s*[:=]\s*[^,;\s]+'),
    re.compile(r'(?i)bearer\s+[a-z0-9\-\._~\+\/]+=*'),
]

DEFAULT_EXPENSE_CATEGORIES = [
    {'name': 'Travel', 'description': 'General travel and transport reimbursements', 'requires_project': 0},
    {'name': 'Transport', 'description': 'General transport costs not tied to a project timeline', 'requires_project': 0},
    {'name': 'Meals', 'description': 'Meal and client entertainment costs', 'requires_project': 1},
    {'name': 'Office Supplies', 'description': 'Office consumables and related purchases', 'requires_project': 1},
    {'name': 'Accommodation', 'description': 'Lodging and stay related costs', 'requires_project': 1},
    {'name': 'Technology', 'description': 'Software, hardware, and technology services', 'requires_project': 1},
    {'name': 'Training', 'description': 'Training and development spend', 'requires_project': 1},
    {'name': 'Other', 'description': 'Miscellaneous costs requiring explicit categorization', 'requires_project': 0},
]


def _unique_emails(values):
    unique = []
    seen = set()
    for value in values or []:
        email_value = str(value or '').strip().lower()
        if not email_value or email_value in seen:
            continue
        seen.add(email_value)
        unique.append(email_value)
    return unique


def resolve_mail_sender():
    configured_sender = MAIL_DEFAULT_SENDER or MAIL_USERNAME
    display_name, sender_address = parseaddr(configured_sender)
    if not sender_address:
        sender_address = MAIL_USERNAME
    if not sender_address:
        return '', ''
    display_name = display_name or SYSTEM_NAME
    return formataddr((display_name, sender_address)), sender_address


def resolve_system_portal_url():
    configured_url = str(SYSTEM_PORTAL_URL or '').strip().rstrip('/')
    if configured_url:
        return configured_url
    if has_request_context():
        request_url = (request.url_root or '').strip().rstrip('/')
        if request_url:
            return request_url
    fallback_url = str(SYSTEM_PORTAL_FALLBACK_URL or '').strip().rstrip('/')
    if fallback_url and not re.match(r'^https?://', fallback_url, flags=re.IGNORECASE):
        fallback_url = ('https://' if ENFORCE_HTTPS else 'http://') + fallback_url.lstrip('/')
    return fallback_url


def resolve_system_destination_url(path=''):
    """Build absolute destination links for email CTAs from a path or full URL."""
    raw_path = str(path or '').strip()
    if not raw_path:
        return resolve_system_portal_url()
    if re.match(r'^https?://', raw_path, flags=re.IGNORECASE):
        return raw_path

    normalized_path = raw_path if raw_path.startswith('/') else f'/{raw_path}'
    base_url = str(resolve_system_portal_url() or '').strip().rstrip('/')
    if not base_url:
        return normalized_path
    return f'{base_url}{normalized_path}'


def build_system_email(subject, greeting, intro_lines, detail_rows=None, action_label='', action_url='', footer_note=''):
    """Create a branded HTML email plus plain-text fallback."""
    safe_subject = html.escape(str(subject or '').strip())
    safe_greeting = html.escape(str(greeting or 'Hello,'))
    safe_system_name = html.escape(SYSTEM_NAME)
    safe_system_name_caps = html.escape(SYSTEM_NAME.upper())

    normalized_intro_lines = [
        str(line).strip() for line in (intro_lines or []) if str(line or '').strip()
    ]
    if not normalized_intro_lines:
        normalized_intro_lines = ['Please review the update below.']

    detail_rows = detail_rows or []

    intro_html = ''.join(
        f"<p style=\"margin:0 0 10px 0;color:{EMAIL_THEME['text']};font-size:15px;line-height:1.62;\">{html.escape(line)}</p>"
        for line in normalized_intro_lines
    )

    detail_html = ''
    detail_text_rows = []
    if detail_rows:
        rows = []
        for index, (label, value) in enumerate(detail_rows):
            safe_label = html.escape(str(label or '').strip())
            safe_value = html.escape(str(value if value is not None else '').strip() or 'Not provided')
            divider_style = f"border-bottom:1px solid {EMAIL_THEME['border']};" if index < len(detail_rows) - 1 else ''
            rows.append(
                f"<tr>"
                f"<td style=\"padding:11px 12px;{divider_style}width:35%;"
                f"font-weight:700;font-size:12px;letter-spacing:0.05em;text-transform:uppercase;color:{EMAIL_THEME['label']};\">{safe_label}</td>"
                f"<td style=\"padding:11px 12px;{divider_style}"
                f"font-size:14px;font-weight:600;color:{EMAIL_THEME['text']};\">{safe_value}</td>"
                f"</tr>"
            )
            detail_text_rows.append(f"{label}: {value if value is not None else 'Not provided'}")

        detail_html = (
            f"<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" "
            f"style=\"margin-top:14px;border:1px solid {EMAIL_THEME['border']};"
            f"border-radius:10px;overflow:hidden;background:{EMAIL_THEME['panel_soft']};border-collapse:separate;\">"
            f"<tr><td style=\"padding:10px 12px;border-bottom:1px solid {EMAIL_THEME['border']};"
            f"font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{EMAIL_THEME['accent']};\">Key Details</td></tr>"
            f"{''.join(rows)}"
            f"</table>"
        )

    action_html = ''
    action_text = ''
    clean_action_label = str(action_label or '').strip()
    clean_action_url = str(action_url or '').strip()
    if clean_action_url and not clean_action_label:
        clean_action_label = f'Open {SYSTEM_NAME}'
    if clean_action_label and clean_action_url:
        safe_action_label = html.escape(clean_action_label)
        safe_action_url = html.escape(clean_action_url)
        action_html = (
            "<table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-top:18px;\">"
            "<tr><td>"
            f"<a href=\"{safe_action_url}\" style=\"display:inline-block;background:{EMAIL_THEME['primary']};"
            "color:#ffffff;text-decoration:none;font-weight:700;font-size:13px;letter-spacing:0.02em;"
            "padding:11px 20px;border-radius:8px;border:1px solid #6bc1ef;\">"
            f"{safe_action_label}"
            "</a>"
            "</td></tr>"
            "</table>"
            f"<p style=\"margin:8px 0 0 0;color:{EMAIL_THEME['muted']};font-size:12px;line-height:1.45;\">"
            "Button not visible? Open this link directly:<br>"
            f"<a href=\"{safe_action_url}\" style=\"color:{EMAIL_THEME['accent']};word-break:break-all;\">{safe_action_url}</a>"
            "</p>"
        )
        action_text = f"{clean_action_label}: {clean_action_url}"

    safe_footer_note = html.escape(str(footer_note or '').strip())
    footer_html = ''
    if safe_footer_note:
        footer_html = (
            f"<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" "
            f"style=\"margin-top:16px;border:1px solid {EMAIL_THEME['border']};"
            f"background:{EMAIL_THEME['panel_ink']};border-radius:10px;overflow:hidden;\">"
            f"<tr><td style=\"padding:12px 14px;color:{EMAIL_THEME['muted']};font-size:12px;line-height:1.6;\">{safe_footer_note}</td></tr>"
            "</table>"
        )

    current_year = datetime.now().year
    html_body = (
        f"<html><body style=\"margin:0;padding:0;background:{EMAIL_THEME['background']};font-family:'Segoe UI',Arial,Helvetica,sans-serif;\">"
        f"<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" bgcolor=\"{EMAIL_THEME['background']}\" "
        f"style=\"width:100%;background:{EMAIL_THEME['background']};padding:24px 10px;\">"
        "<tr><td align=\"center\">"
        f"<table role=\"presentation\" width=\"680\" cellspacing=\"0\" cellpadding=\"0\" "
        f"style=\"max-width:680px;width:100%;background:{EMAIL_THEME['panel']};border:1px solid {EMAIL_THEME['border']};"
        f"border-radius:14px;overflow:hidden;\">"
        f"<tr><td style=\"padding:18px 22px;background:{EMAIL_THEME['panel_ink']};border-bottom:1px solid {EMAIL_THEME['border']};\">"
        f"<div style=\"font-size:22px;line-height:1;color:{EMAIL_THEME['accent']};font-weight:700;\">&#10003; "
        f"<span style=\"font-size:21px;color:#dcecff;letter-spacing:0.06em;vertical-align:1px;\">{safe_system_name_caps}</span></div>"
        f"<div style=\"margin-top:10px;font-size:22px;font-weight:700;line-height:1.3;color:#ffffff;\">{safe_subject}</div>"
        "</td></tr>"
        "<tr><td style=\"padding:22px 22px 20px 22px;\">"
        f"<p style=\"margin:0 0 12px 0;color:#ffffff;font-size:35px;font-weight:700;line-height:1.18;\">{safe_greeting}</p>"
        f"<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" "
        f"style=\"border:1px solid {EMAIL_THEME['border']};background:{EMAIL_THEME['panel_soft']};"
        f"border-radius:10px;overflow:hidden;\">"
        f"<tr><td style=\"padding:14px 14px 6px 14px;\">{intro_html}</td></tr>"
        "</table>"
        f"{detail_html}"
        f"{action_html}"
        f"{footer_html}"
        "</td></tr>"
        f"<tr><td style=\"padding:14px 22px;border-top:1px solid {EMAIL_THEME['border']};background:{EMAIL_THEME['panel_ink']};\">"
        f"<p style=\"margin:0;color:{EMAIL_THEME['muted']};font-size:12px;line-height:1.5;\">"
        f"This notification was sent by {safe_system_name}. © {current_year} {safe_system_name}"
        "</p>"
        "</td></tr>"
        "</table>"
        "</td></tr></table>"
        "</body></html>"
    )

    text_lines = [greeting, '']
    text_lines.extend(normalized_intro_lines)

    if detail_text_rows:
        text_lines.append('')
        text_lines.extend(detail_text_rows)

    if action_text:
        text_lines.append('')
        text_lines.append(action_text)

    footer_note_text = str(footer_note or '').strip()
    if footer_note_text:
        text_lines.append('')
        text_lines.append(footer_note_text)

    text_lines.append('')
    text_lines.append(f"- {SYSTEM_NAME}")
    text_body = '\n'.join(text_lines)

    return text_body, html_body


def send_email_notification(subject, body, recipients, html_body=''):
    recipient_list = _unique_emails(recipients)
    if not recipient_list:
        return False, 'No recipients configured'

    if not MAIL_SERVER or not MAIL_PORT:
        return False, 'Mail server is not configured'

    sender_header, sender_address = resolve_mail_sender()
    if not sender_address:
        return False, 'Mail sender is not configured'

    message = EmailMessage()
    message['Subject'] = subject
    message['From'] = sender_header
    message['To'] = ', '.join(recipient_list)
    message.set_content(body)
    if str(html_body or '').strip():
        message.add_alternative(html_body, subtype='html')

    try:
        with smtplib.SMTP(MAIL_SERVER, MAIL_PORT, timeout=MAIL_TIMEOUT_SECONDS) as smtp:
            smtp.ehlo()
            if MAIL_USE_TLS:
                smtp.starttls()
                smtp.ehlo()
            if MAIL_USERNAME and MAIL_PASSWORD:
                smtp.login(MAIL_USERNAME, MAIL_PASSWORD)
            smtp.send_message(message)

        logging.getLogger('audit').info(
            f"MAIL_SENT | subject={subject} | recipients={len(recipient_list)}"
        )
        return True, ''
    except Exception as exc:
        logging.getLogger('audit').warning(
            f"MAIL_FAILED | subject={subject} | recipients={len(recipient_list)} | error={exc}"
        )
        return False, str(exc)


def get_admin_notification_recipients():
    recipients = []
    if ADMIN_NOTIFICATION_EMAIL:
        recipients.append(ADMIN_NOTIFICATION_EMAIL)

    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            """
            SELECT email
            FROM users
            WHERE role IN ('administrator', 'admin')
              AND is_active = TRUE
              AND LOWER(COALESCE(status, 'active')) = 'active'
            """
        )
        recipients.extend(row.get('email') for row in cursor.fetchall() if row.get('email'))
    except Exception as exc:
        logging.getLogger('audit').warning(f"Admin email lookup failed: {exc}")
    finally:
        if cursor is not None:
            cursor.close()

    if not recipients and MAIL_USERNAME:
        recipients.append(MAIL_USERNAME)

    return _unique_emails(recipients)


def get_primary_admin_contact_email():
    recipients = get_admin_notification_recipients()
    return recipients[0] if recipients else ''


def notify_admin_new_registration(username, surname, email, department, branch):
    recipients = get_admin_notification_recipients()
    if not recipients:
        return False, 'No admin recipients available'

    full_name = f"{username or ''} {surname or ''}".strip() or str(username or 'Unknown')
    submitted_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    subject = f'{SYSTEM_NAME}: New user registration pending activation'
    body, html_body = build_system_email(
        subject=subject,
        greeting='Hello Administrator,',
        intro_lines=[
            'A new user has registered and is waiting for account activation and role assignment.',
            'Please review the user details below and complete onboarding in User Management.',
        ],
        detail_rows=[
            ('Name', full_name),
            ('Email', email),
            ('Department', department or 'Not provided'),
            ('Branch', branch or 'Not provided'),
            ('Submitted At', submitted_at),
        ],
        action_label='Open Signup Page',
        action_url=resolve_system_destination_url('/register'),
        footer_note='Approval and role assignment can only be completed by an active administrator account.',
    )
    return send_email_notification(subject, body, recipients, html_body=html_body)


def notify_admin_inactive_login_attempt(email):
    recipients = get_admin_notification_recipients()
    if not recipients:
        return False, 'No admin recipients available'

    attempted_at = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    ip_address = request.remote_addr or 'Unknown'
    subject = f'{SYSTEM_NAME}: Inactive account login attempt'
    body, html_body = build_system_email(
        subject=subject,
        greeting='Hello Administrator,',
        intro_lines=[
            'An inactive account attempted to sign in to the system.',
            'If the account should be active, please review and update the user status and role.',
        ],
        detail_rows=[
            ('Email', email),
            ('IP Address', ip_address),
            ('Attempted At', attempted_at),
        ],
        action_label='Review User Status',
        action_url=resolve_system_destination_url('/admin/users'),
        footer_note='This is an automated security alert generated by login policy controls.',
    )
    return send_email_notification(subject, body, recipients, html_body=html_body)


def notify_user_role_assignment(user_email, username, new_role):
    if not user_email:
        return False, 'User email not available'

    label = role_label(new_role)
    subject = f'{SYSTEM_NAME}: Your role has been updated'
    body, html_body = build_system_email(
        subject=subject,
        greeting=f"Hello {username or 'User'},",
        intro_lines=[
            f'Your account role in {SYSTEM_NAME} has been updated by an administrator.',
            'Please review your new access level below.',
        ],
        detail_rows=[
            ('New Role', label),
        ],
        action_label='Sign In to Review Access',
        action_url=resolve_system_destination_url('/login'),
        footer_note='If this change looks incorrect, contact your administrator immediately.',
    )
    return send_email_notification(subject, body, [user_email], html_body=html_body)


def notify_user_account_status_change(user_email, username, is_active):
    if not user_email:
        return False, 'User email not available'

    if is_active:
        subject = f'{SYSTEM_NAME}: Your account is now active'
        body, html_body = build_system_email(
            subject=subject,
            greeting=f"Hello {username or 'User'},",
            intro_lines=[
                f'Your {SYSTEM_NAME} account has been activated by an administrator.',
                'You can now sign in and continue with expense activities.',
            ],
            detail_rows=[('Account Status', 'Active')],
            action_label='Sign In to System',
            action_url=resolve_system_destination_url('/login'),
            footer_note='Welcome back. Keep your credentials private and report suspicious access immediately.',
        )
    else:
        subject = f'{SYSTEM_NAME}: Your account has been deactivated'
        body, html_body = build_system_email(
            subject=subject,
            greeting=f"Hello {username or 'User'},",
            intro_lines=[
                f'Your {SYSTEM_NAME} account has been deactivated by an administrator.',
                'Please contact your administrator if you need this access restored.',
            ],
            detail_rows=[('Account Status', 'Inactive')],
            footer_note='This status change prevents system sign-in until reactivation.',
        )

    return send_email_notification(subject, body, [user_email], html_body=html_body)


def get_password_reset_serializer():
    return URLSafeTimedSerializer(app.secret_key, salt=PASSWORD_RESET_SALT)


def password_reset_fingerprint(password_hash):
    return hashlib.sha256(str(password_hash or '').encode('utf-8')).hexdigest()[:20]


def generate_password_reset_token(account):
    payload = {
        'uid': int(account.get('id') or 0),
        'email': str(account.get('email') or '').strip().lower(),
        'fp': password_reset_fingerprint(account.get('password')),
        'issued_at': int(time.time()),
    }
    return get_password_reset_serializer().dumps(payload)


def decode_password_reset_token(token):
    try:
        payload = get_password_reset_serializer().loads(
            token,
            max_age=max(60, PASSWORD_RESET_TOKEN_MINUTES * 60),
        )
    except SignatureExpired:
        return None, 'This password reset link has expired. Please request a new one.'
    except BadData:
        return None, 'This password reset link is invalid. Please request a new one.'

    if not isinstance(payload, dict):
        return None, 'This password reset link is invalid. Please request a new one.'

    user_id = int(payload.get('uid') or 0)
    email = str(payload.get('email') or '').strip().lower()
    fingerprint = str(payload.get('fp') or '').strip()

    if user_id <= 0 or not email or not fingerprint:
        return None, 'This password reset link is invalid. Please request a new one.'

    return payload, ''


def notify_user_password_reset_link(user_email, username, reset_url):
    if not user_email:
        return False, 'User email not available'

    reset_link = str(reset_url or '').strip()
    if not reset_link or '/reset-password/' not in reset_link.lower():
        return False, 'Password reset link is invalid or missing token path'

    subject = f'{SYSTEM_NAME}: Password reset request'
    body, html_body = build_system_email(
        subject=subject,
        greeting=f"Hello {username or 'User'},",
        intro_lines=[
            f'We received a request to reset your {SYSTEM_NAME} account password.',
            f'This secure link expires in {PASSWORD_RESET_TOKEN_MINUTES} minutes.',
        ],
        detail_rows=[
            ('Account Email', user_email),
            ('Link Validity', f'{PASSWORD_RESET_TOKEN_MINUTES} minutes'),
        ],
        action_label='Reset Password',
        action_url=reset_link,
        footer_note='If you did not request this, you can ignore this email and your current password will remain unchanged.',
    )
    return send_email_notification(subject, body, [user_email], html_body=html_body)


def normalize_role(role):
    """Normalize role names for consistent authorization and template behavior."""
    role_value = str(role or 'employee').strip().lower()
    return ROLE_ALIASES.get(role_value, role_value)


def role_label(role):
    normalized = normalize_role(role)
    return ROLE_LABELS.get(normalized, normalized.replace('_', ' ').title())


def user_has_role(user_role, *roles):
    normalized_user_role = normalize_role(user_role)
    allowed_roles = {normalize_role(item) for item in roles}
    return normalized_user_role in allowed_roles


def hash_password(password):
    """Hash password using bcrypt with a unique per-password salt."""
    encoded_password = (password or '').encode('utf-8')
    return bcrypt.hashpw(encoded_password, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode('utf-8')


def is_bcrypt_hash(password_hash):
    return isinstance(password_hash, str) and password_hash.startswith(('$2a$', '$2b$', '$2y$'))


def verify_password(password_hash, password):
    """Verify bcrypt hashes and gracefully support legacy Werkzeug hashes."""
    if not password_hash:
        return False

    if is_bcrypt_hash(password_hash):
        try:
            return bcrypt.checkpw((password or '').encode('utf-8'), password_hash.encode('utf-8'))
        except ValueError:
            return False

    # Backward compatibility for users created before bcrypt migration.
    return legacy_check_password_hash(password_hash, password or '')


def encrypt_sensitive_value(value):
    """Encrypt sensitive field values before persisting to the database."""
    if value is None:
        return None

    plain_text = str(value).strip()
    if not plain_text:
        return None

    if plain_text.startswith(ENCRYPTED_FIELD_PREFIX):
        return plain_text

    encrypted = cipher_suite.encrypt(plain_text.encode('utf-8')).decode('utf-8')
    return f"{ENCRYPTED_FIELD_PREFIX}{encrypted}"


def decrypt_sensitive_value(value):
    """Decrypt sensitive field values when rendering to authorized users."""
    if value is None:
        return None

    raw_value = str(value)
    if not raw_value.startswith(ENCRYPTED_FIELD_PREFIX):
        return raw_value

    token = raw_value[len(ENCRYPTED_FIELD_PREFIX):]
    try:
        return cipher_suite.decrypt(token.encode('utf-8')).decode('utf-8')
    except Exception:
        return ''


def resolve_receipt_path(receipt_path):
    """Resolve stored receipt path to a safe absolute path in approved directories."""
    if not receipt_path:
        return None

    normalized_name = os.path.basename(str(receipt_path).replace('\\', '/'))
    if not normalized_name:
        return None

    for base_dir in [RECEIPT_UPLOAD_ABSOLUTE_DIR, LEGACY_RECEIPT_UPLOAD_ABSOLUTE_DIR]:
        candidate = os.path.abspath(os.path.join(base_dir, normalized_name))
        base_abs = os.path.abspath(base_dir)
        if candidate.startswith(base_abs + os.sep) and os.path.isfile(candidate):
            return candidate

    return None


def allowed_receipt_mime_type(receipt):
    mimetype = (getattr(receipt, 'mimetype', '') or '').lower().strip()
    if not mimetype:
        return True
    if mimetype in ALLOWED_RECEIPT_MIME_TYPES:
        return True
    return False


def receipt_file_size(receipt):
    stream = getattr(receipt, 'stream', None)
    if stream is None:
        return 0

    current_position = stream.tell()
    stream.seek(0, os.SEEK_END)
    file_size = stream.tell()
    stream.seek(current_position)
    return file_size


def validate_receipt_upload(receipt):
    """Validate receipt extension, MIME type, and file size limits."""
    if not receipt or not getattr(receipt, 'filename', None):
        return True, ''

    if not allowed_receipt_file(receipt.filename):
        return False, 'Unsupported receipt file type. Allowed: PDF, JPG, PNG, DOC, DOCX.'

    if not allowed_receipt_mime_type(receipt):
        return False, 'Unsupported receipt content type.'

    try:
        upload_size = receipt_file_size(receipt)
    except Exception:
        return False, 'Unable to validate uploaded receipt size.'

    if upload_size > MAX_RECEIPT_SIZE_BYTES:
        max_size_mb = MAX_RECEIPT_SIZE_BYTES // (1024 * 1024)
        return False, f'Receipt file is too large. Maximum allowed size is {max_size_mb} MB.'

    return True, ''


def allowed_receipt_file(filename):
    """Check if uploaded receipt has an allowed extension."""
    if not filename or '.' not in filename:
        return False
    extension = filename.rsplit('.', 1)[1].lower()
    return extension in ALLOWED_RECEIPT_EXTENSIONS


def resolve_chat_attachment_path(attachment_path):
    """Resolve a chat attachment path to the allowed upload directory."""
    if not attachment_path:
        return None

    normalized_name = os.path.basename(str(attachment_path).replace('\\', '/'))
    if not normalized_name:
        return None

    candidate = os.path.abspath(os.path.join(CHAT_ATTACHMENT_UPLOAD_ABSOLUTE_DIR, normalized_name))
    base_abs = os.path.abspath(CHAT_ATTACHMENT_UPLOAD_ABSOLUTE_DIR)
    if candidate.startswith(base_abs + os.sep) and os.path.isfile(candidate):
        return candidate
    return None


def allowed_chat_attachment_file(filename):
    if not filename or '.' not in filename:
        return False
    extension = filename.rsplit('.', 1)[1].lower()
    return extension in ALLOWED_CHAT_ATTACHMENT_EXTENSIONS


def normalize_chat_attachment_mime(mimetype_value):
    mimetype = (mimetype_value or '').lower().strip()
    if ';' in mimetype:
        mimetype = mimetype.split(';', 1)[0].strip()

    # Browser recorders may produce video/webm for audio-only streams.
    if mimetype == 'video/webm':
        return 'audio/webm'
    if mimetype == 'audio/x-m4a':
        return 'audio/m4a'
    if mimetype == 'audio/aac':
        return 'audio/mp4'
    return mimetype


def chat_attachment_file_size(attachment):
    stream = getattr(attachment, 'stream', None)
    if stream is None:
        return 0

    current_position = stream.tell()
    stream.seek(0, os.SEEK_END)
    file_size = stream.tell()
    stream.seek(current_position)
    return file_size


def allowed_chat_attachment_mime_type(attachment):
    mimetype = normalize_chat_attachment_mime(getattr(attachment, 'mimetype', ''))
    if not mimetype or mimetype == 'application/octet-stream':
        return True

    if mimetype in ALLOWED_CHAT_ATTACHMENT_MIME_TYPES:
        return True

    attachment_name = getattr(attachment, 'filename', '') or ''
    if '.' not in attachment_name:
        return False

    extension = attachment_name.rsplit('.', 1)[1].lower()
    if extension in {'mp3', 'wav', 'ogg', 'm4a', 'webm'} and mimetype.startswith('audio/'):
        return True

    return False


def validate_chat_attachment(attachment):
    if not attachment or not getattr(attachment, 'filename', None):
        return True, ''

    if not allowed_chat_attachment_file(attachment.filename):
        return False, 'Unsupported attachment type. Use document, image, or audio formats only.'

    if not allowed_chat_attachment_mime_type(attachment):
        return False, 'Attachment content type is not supported.'

    try:
        upload_size = chat_attachment_file_size(attachment)
    except Exception:
        return False, 'Unable to validate attachment size.'

    if upload_size > MAX_RECEIPT_SIZE_BYTES:
        max_size_mb = max(1, MAX_RECEIPT_SIZE_BYTES // (1024 * 1024))
        return False, f'Attachment too large. Maximum allowed size is {max_size_mb} MB.'

    return True, ''


def generate_csrf_token():
    token = session.get(CSRF_FIELD_NAME)
    if not token:
        token = secrets.token_urlsafe(32)
        session[CSRF_FIELD_NAME] = token
    return token


def validate_csrf_token(submitted_token):
    expected_token = session.get(CSRF_FIELD_NAME)
    if not expected_token or not submitted_token:
        return False
    return hmac.compare_digest(str(expected_token), str(submitted_token))


def request_uses_secure_transport():
    if request.is_secure:
        return True
    forwarded_proto = (request.headers.get('X-Forwarded-Proto') or '').split(',')[0].strip().lower()
    return forwarded_proto == 'https'


def request_targets_localhost():
    host_header = (request.host or '').strip()
    host_name = host_header.split(':', 1)[0].lower()
    return host_name in {'localhost', '127.0.0.1', '::1'}


@app.context_processor
def inject_role_helpers():
    """Expose role helper values/functions to templates for consistent UI rules."""
    current_role = normalize_role(session.get('role')) if session.get('loggedin') else None
    suspicious_alert_count = 0
    unread_chat_count = 0
    unread_announcement_count = 0

    if session.get('loggedin') and current_role in ['administrator', 'audit_officer']:
        cursor = None
        try:
            cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
            suspicious_placeholders = ', '.join(['%s'] * len(SUSPICIOUS_AUDIT_ACTIONS))
            query_with_attendance = f"""
                SELECT COUNT(*) as total
                                FROM audit_logs al
                                LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
                                WHERE al.action IN ({suspicious_placeholders})
                                    AND al.timestamp >= DATE_SUB(NOW(), INTERVAL 12 HOUR)
                                    AND aae.audit_log_id IS NULL
            """
            fallback_query = f"""
                SELECT COUNT(*) as total
                FROM audit_logs
                WHERE action IN ({suspicious_placeholders})
                  AND timestamp >= DATE_SUB(NOW(), INTERVAL 12 HOUR)
            """

            attendance_ready = ensure_audit_attendance_schema()
            if attendance_ready:
                cursor.execute(query_with_attendance, SUSPICIOUS_AUDIT_ACTIONS)
            else:
                cursor.execute(fallback_query, SUSPICIOUS_AUDIT_ACTIONS)
            row = cursor.fetchone() or {'total': 0}
            suspicious_alert_count = int(row.get('total') or 0)
        except Exception as exc:
            audit_logger.warning(f"Suspicious activity query failed: {exc}")
        finally:
            if cursor is not None:
                cursor.close()

    if session.get('loggedin'):
        message_cursor = None
        try:
            user_id = int(session.get('id') or 0)
            if user_id > 0 and ensure_messaging_schema():
                message_cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
                message_cursor.execute(
                    """
                    SELECT m.channel, COUNT(*) as total
                    FROM communication_messages m
                    INNER JOIN communication_message_recipients mr
                            ON mr.message_id = m.id AND mr.user_id = %s
                    LEFT JOIN communication_reads r
                           ON r.message_id = m.id AND r.user_id = %s
                    WHERE m.sender_id <> %s
                      AND r.id IS NULL
                      AND (m.expires_at IS NULL OR m.expires_at > NOW())
                    GROUP BY m.channel
                    """,
                    (user_id, user_id, user_id),
                )
                for row in message_cursor.fetchall():
                    channel = (row.get('channel') or '').strip().lower()
                    total = int(row.get('total') or 0)
                    if channel == 'chat':
                        unread_chat_count = total
                    elif channel == 'announcement':
                        unread_announcement_count = total
        except Exception as exc:
            audit_logger.warning(f"Message unread count query failed: {exc}")
        finally:
            if message_cursor is not None:
                message_cursor.close()

    def has_role(*roles):
        if not session.get('loggedin'):
            return False
        return user_has_role(current_role, *roles)

    def static_asset_version(relative_path):
        try:
            static_path = os.path.join(app.static_folder, relative_path)
            stat_info = os.stat(static_path)
            return f"{stat_info.st_mtime_ns}-{stat_info.st_size}"
        except (OSError, TypeError, ValueError):
            return str(time.time_ns())

    return {
        'current_role': current_role,
        'current_role_label': role_label(current_role) if current_role else '',
        'role_label': role_label,
        'has_role': has_role,
        'csrf_token': generate_csrf_token,
        'finance_approval_threshold': FINANCE_APPROVAL_THRESHOLD,
        'suspicious_alert_count': suspicious_alert_count,
        'has_suspicious_activity': suspicious_alert_count > 0,
        'unread_chat_count': unread_chat_count,
        'unread_announcement_count': unread_announcement_count,
        'unread_message_count': unread_chat_count + unread_announcement_count,
        'has_unread_messages': (unread_chat_count + unread_announcement_count) > 0,
        'static_asset_version': static_asset_version,
    }

def get_db_connection():
    """Return a usable DB connection in all request contexts."""
    connection = mysql.connection
    if connection is None:
        if 'mysql_fallback_connection' not in g:
            g.mysql_fallback_connection = mysql.connect
        connection = g.mysql_fallback_connection
    return connection


def ensure_audit_attendance_schema():
    """Ensure append-only attendance events schema exists for suspicious audit alerts."""
    global AUDIT_ATTENDANCE_SCHEMA_READY
    if AUDIT_ATTENDANCE_SCHEMA_READY:
        return True

    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_attendance_events (
                id INT AUTO_INCREMENT PRIMARY KEY,
                audit_log_id INT NOT NULL,
                attended_by INT NULL,
                attended_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                note VARCHAR(255) NULL,
                UNIQUE KEY uk_audit_attendance_log (audit_log_id),
                INDEX idx_audit_attendance_actor (attended_by),
                INDEX idx_audit_attendance_time (attended_at),
                CONSTRAINT fk_audit_attendance_log FOREIGN KEY (audit_log_id) REFERENCES audit_logs(id) ON DELETE CASCADE,
                CONSTRAINT fk_audit_attendance_user FOREIGN KEY (attended_by) REFERENCES users(id) ON DELETE SET NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)

        cursor.execute("""
            SELECT COLUMN_NAME
            FROM information_schema.COLUMNS
            WHERE TABLE_SCHEMA = DATABASE()
              AND TABLE_NAME = 'audit_logs'
              AND COLUMN_NAME IN ('attended', 'attended_by', 'attended_at')
        """)
        existing_columns = {row.get('COLUMN_NAME') for row in cursor.fetchall()}
        has_legacy_columns = {'attended', 'attended_by', 'attended_at'}.issubset(existing_columns)

        if has_legacy_columns:
            cursor.execute(
                """
                INSERT IGNORE INTO audit_attendance_events (audit_log_id, attended_by, attended_at, note)
                SELECT id, attended_by, COALESCE(attended_at, timestamp), 'Migrated from legacy mutable attendance state'
                FROM audit_logs
                WHERE COALESCE(attended, 0) = 1
                """
            )

        get_db_connection().commit()

        AUDIT_ATTENDANCE_SCHEMA_READY = True
        return True
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.warning(f"Audit attendance schema check failed: {exc}")
        return False
    finally:
        if cursor is not None:
            cursor.close()


def _schema_table_exists(cursor, table_name):
    cursor.execute(
        """
        SELECT COUNT(*) as total
        FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = %s
        """,
        (table_name,),
    )
    return int((cursor.fetchone() or {}).get('total') or 0) > 0


def _schema_column_exists(cursor, table_name, column_name):
    cursor.execute(
        """
        SELECT COUNT(*) as total
        FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = %s
          AND COLUMN_NAME = %s
        """,
        (table_name, column_name),
    )
    return int((cursor.fetchone() or {}).get('total') or 0) > 0


def _schema_index_exists(cursor, table_name, index_name):
    cursor.execute(
        """
        SELECT COUNT(*) as total
        FROM information_schema.STATISTICS
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = %s
          AND INDEX_NAME = %s
        """,
        (table_name, index_name),
    )
    return int((cursor.fetchone() or {}).get('total') or 0) > 0


def _schema_fk_for_column_exists(cursor, table_name, column_name, referenced_table):
    cursor.execute(
        """
        SELECT COUNT(*) as total
        FROM information_schema.KEY_COLUMN_USAGE
        WHERE TABLE_SCHEMA = DATABASE()
          AND TABLE_NAME = %s
          AND COLUMN_NAME = %s
          AND REFERENCED_TABLE_NAME = %s
        """,
        (table_name, column_name, referenced_table),
    )
    return int((cursor.fetchone() or {}).get('total') or 0) > 0


def ensure_project_governance_schema():
    """Ensure category-governed project fields exist for role-specific workflows."""
    global PROJECT_GOVERNANCE_SCHEMA_READY
    if PROJECT_GOVERNANCE_SCHEMA_READY:
        return True

    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS branches (
                id INT AUTO_INCREMENT PRIMARY KEY,
                branch_name VARCHAR(100) NOT NULL UNIQUE,
                status ENUM('active', 'inactive') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )
        if not _schema_column_exists(cursor, 'branches', 'status'):
            cursor.execute("ALTER TABLE branches ADD COLUMN status ENUM('active', 'inactive') DEFAULT 'active'")

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS expense_categories (
                id INT AUTO_INCREMENT PRIMARY KEY,
                category_name VARCHAR(120) NOT NULL UNIQUE,
                description TEXT,
                requires_project TINYINT(1) NOT NULL DEFAULT 1,
                line_manager_id INT NULL,
                branch_id INT NULL,
                status ENUM('active', 'inactive') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                INDEX idx_category_status (status),
                INDEX idx_category_manager (line_manager_id),
                INDEX idx_category_branch (branch_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        if not _schema_column_exists(cursor, 'expense_categories', 'description'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN description TEXT")
        if not _schema_column_exists(cursor, 'expense_categories', 'requires_project'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN requires_project TINYINT(1) NOT NULL DEFAULT 1")
        if not _schema_column_exists(cursor, 'expense_categories', 'line_manager_id'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN line_manager_id INT NULL")
        if not _schema_column_exists(cursor, 'expense_categories', 'branch_id'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN branch_id INT NULL")
        if not _schema_column_exists(cursor, 'expense_categories', 'status'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN status ENUM('active', 'inactive') DEFAULT 'active'")
        if not _schema_column_exists(cursor, 'expense_categories', 'created_at'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
        if not _schema_column_exists(cursor, 'expense_categories', 'updated_at'):
            cursor.execute("ALTER TABLE expense_categories ADD COLUMN updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP")
        if not _schema_index_exists(cursor, 'expense_categories', 'idx_category_status'):
            cursor.execute("ALTER TABLE expense_categories ADD INDEX idx_category_status (status)")
        if not _schema_index_exists(cursor, 'expense_categories', 'idx_category_manager'):
            cursor.execute("ALTER TABLE expense_categories ADD INDEX idx_category_manager (line_manager_id)")
        if not _schema_index_exists(cursor, 'expense_categories', 'idx_category_branch'):
            cursor.execute("ALTER TABLE expense_categories ADD INDEX idx_category_branch (branch_id)")
        if _schema_table_exists(cursor, 'users') and not _schema_fk_for_column_exists(cursor, 'expense_categories', 'line_manager_id', 'users'):
            cursor.execute(
                """
                ALTER TABLE expense_categories
                ADD CONSTRAINT fk_expense_categories_manager
                FOREIGN KEY (line_manager_id) REFERENCES users(id) ON DELETE SET NULL
                """
            )
        if _schema_table_exists(cursor, 'branches') and not _schema_fk_for_column_exists(cursor, 'expense_categories', 'branch_id', 'branches'):
            cursor.execute(
                """
                ALTER TABLE expense_categories
                ADD CONSTRAINT fk_expense_categories_branch
                FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE SET NULL
                """
            )

        if _schema_table_exists(cursor, 'projects'):
            if not _schema_column_exists(cursor, 'projects', 'category_id'):
                cursor.execute("ALTER TABLE projects ADD COLUMN category_id INT NULL")
            if not _schema_column_exists(cursor, 'projects', 'start_date'):
                cursor.execute("ALTER TABLE projects ADD COLUMN start_date DATE NULL")
            if not _schema_column_exists(cursor, 'projects', 'end_date'):
                cursor.execute("ALTER TABLE projects ADD COLUMN end_date DATE NULL")
            if not _schema_column_exists(cursor, 'projects', 'created_by'):
                cursor.execute("ALTER TABLE projects ADD COLUMN created_by INT NULL")
            if not _schema_index_exists(cursor, 'projects', 'idx_project_category'):
                cursor.execute("ALTER TABLE projects ADD INDEX idx_project_category (category_id)")
            if not _schema_index_exists(cursor, 'projects', 'idx_project_window'):
                cursor.execute("ALTER TABLE projects ADD INDEX idx_project_window (start_date, end_date)")
            if not _schema_fk_for_column_exists(cursor, 'projects', 'category_id', 'expense_categories'):
                cursor.execute(
                    """
                    ALTER TABLE projects
                    ADD CONSTRAINT fk_projects_category
                    FOREIGN KEY (category_id) REFERENCES expense_categories(id) ON DELETE SET NULL
                    """
                )
            if _schema_table_exists(cursor, 'users') and not _schema_fk_for_column_exists(cursor, 'projects', 'created_by', 'users'):
                cursor.execute(
                    """
                    ALTER TABLE projects
                    ADD CONSTRAINT fk_projects_created_by
                    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
                    """
                )

        if _schema_table_exists(cursor, 'users'):
            cursor.execute(
                """
                INSERT INTO branches (branch_name, status)
                SELECT DISTINCT branch, 'active'
                FROM users
                WHERE branch IS NOT NULL AND branch <> ''
                ON DUPLICATE KEY UPDATE status = VALUES(status)
                """
            )

        for category in DEFAULT_EXPENSE_CATEGORIES:
            cursor.execute(
                """
                INSERT INTO expense_categories (category_name, description, requires_project, status)
                VALUES (%s, %s, %s, 'active')
                ON DUPLICATE KEY UPDATE
                    description = VALUES(description),
                    requires_project = VALUES(requires_project),
                    status = VALUES(status)
                """,
                (category['name'], category['description'], int(category['requires_project'])),
            )

        get_db_connection().commit()
        PROJECT_GOVERNANCE_SCHEMA_READY = True
        return True
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.warning(f"Project governance schema check failed: {exc}")
        return False
    finally:
        if cursor is not None:
            cursor.close()


def ensure_messaging_schema():
    """Ensure collaboration tables exist for direct chat, group chat, and targeted announcements."""
    global MESSAGING_SCHEMA_READY
    if MESSAGING_SCHEMA_READY:
        return True

    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS communication_chat_rooms (
                id INT AUTO_INCREMENT PRIMARY KEY,
                room_name VARCHAR(180) NOT NULL,
                room_type ENUM('global', 'direct', 'group') NOT NULL DEFAULT 'group',
                created_by INT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_rooms_type_created (room_type, created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS communication_chat_room_members (
                id INT AUTO_INCREMENT PRIMARY KEY,
                room_id INT NOT NULL,
                user_id INT NOT NULL,
                added_by INT NULL,
                added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_room_user (room_id, user_id),
                FOREIGN KEY (room_id) REFERENCES communication_chat_rooms(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (added_by) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_room_members_user (user_id),
                INDEX idx_room_members_room (room_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS communication_messages (
                id INT AUTO_INCREMENT PRIMARY KEY,
                sender_id INT NOT NULL,
                room_id INT NULL,
                channel ENUM('chat', 'announcement') NOT NULL DEFAULT 'chat',
                subject VARCHAR(160) NULL,
                message TEXT NOT NULL,
                audience_label VARCHAR(180) NULL,
                attachment_name VARCHAR(255) NULL,
                attachment_path VARCHAR(255) NULL,
                attachment_mime VARCHAR(120) NULL,
                attachment_size BIGINT NULL,
                expires_at TIMESTAMP NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_messages_channel_created (channel, created_at),
                INDEX idx_messages_sender (sender_id),
                INDEX idx_messages_room_created (room_id, created_at),
                INDEX idx_messages_expiry (expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS communication_message_recipients (
                id INT AUTO_INCREMENT PRIMARY KEY,
                message_id INT NOT NULL,
                user_id INT NOT NULL,
                recipient_type ENUM('public', 'direct', 'group', 'project', 'category', 'branch') NOT NULL DEFAULT 'public',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_message_recipient (message_id, user_id),
                FOREIGN KEY (message_id) REFERENCES communication_messages(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_recipients_user (user_id),
                INDEX idx_recipients_message (message_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS communication_reads (
                id INT AUTO_INCREMENT PRIMARY KEY,
                message_id INT NOT NULL,
                user_id INT NOT NULL,
                read_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE KEY uk_message_user (message_id, user_id),
                FOREIGN KEY (message_id) REFERENCES communication_messages(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_reads_user (user_id),
                INDEX idx_reads_message (message_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """
        )

        if not _schema_column_exists(cursor, 'communication_messages', 'room_id'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN room_id INT NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'subject'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN subject VARCHAR(160) NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'audience_label'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN audience_label VARCHAR(180) NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'expires_at'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN expires_at TIMESTAMP NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'attachment_name'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN attachment_name VARCHAR(255) NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'attachment_path'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN attachment_path VARCHAR(255) NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'attachment_mime'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN attachment_mime VARCHAR(120) NULL")
        if not _schema_column_exists(cursor, 'communication_messages', 'attachment_size'):
            cursor.execute("ALTER TABLE communication_messages ADD COLUMN attachment_size BIGINT NULL")
        if not _schema_index_exists(cursor, 'communication_messages', 'idx_messages_expiry'):
            cursor.execute("ALTER TABLE communication_messages ADD INDEX idx_messages_expiry (expires_at)")
        if not _schema_index_exists(cursor, 'communication_messages', 'idx_messages_room_created'):
            cursor.execute("ALTER TABLE communication_messages ADD INDEX idx_messages_room_created (room_id, created_at)")
        if _schema_table_exists(cursor, 'communication_chat_rooms') and not _schema_fk_for_column_exists(cursor, 'communication_messages', 'room_id', 'communication_chat_rooms'):
            cursor.execute(
                """
                ALTER TABLE communication_messages
                ADD CONSTRAINT fk_communication_messages_room
                FOREIGN KEY (room_id) REFERENCES communication_chat_rooms(id) ON DELETE SET NULL
                """
            )
        if not _schema_index_exists(cursor, 'communication_chat_room_members', 'uk_room_user'):
            cursor.execute("ALTER TABLE communication_chat_room_members ADD UNIQUE KEY uk_room_user (room_id, user_id)")
        if not _schema_index_exists(cursor, 'communication_message_recipients', 'uk_message_recipient'):
            cursor.execute("ALTER TABLE communication_message_recipients ADD UNIQUE KEY uk_message_recipient (message_id, user_id)")
        if not _schema_index_exists(cursor, 'communication_reads', 'uk_message_user'):
            cursor.execute("ALTER TABLE communication_reads ADD UNIQUE KEY uk_message_user (message_id, user_id)")

        owner_id = int(session.get('id') or 0)
        if owner_id <= 0:
            cursor.execute("SELECT id FROM users ORDER BY id ASC LIMIT 1")
            owner_row = cursor.fetchone() or {}
            owner_id = int(owner_row.get('id') or 0)

        global_room_id = None
        cursor.execute(
            """
            SELECT id
            FROM communication_chat_rooms
            WHERE room_type = 'global'
            ORDER BY id ASC
            LIMIT 1
            """
        )
        global_room = cursor.fetchone()
        if global_room:
            global_room_id = int(global_room.get('id') or 0)
        else:
            cursor.execute(
                """
                INSERT INTO communication_chat_rooms (room_name, room_type, created_by)
                VALUES (%s, 'global', %s)
                """,
                ('Global Team Chat', owner_id or None),
            )
            global_room_id = int(cursor.lastrowid or 0)

        if global_room_id > 0 and _schema_table_exists(cursor, 'users'):
            cursor.execute(
                """
                INSERT IGNORE INTO communication_chat_room_members (room_id, user_id, added_by)
                SELECT %s, id, %s
                FROM users
                WHERE is_active = TRUE
                """,
                (global_room_id, owner_id or None),
            )

            cursor.execute(
                """
                UPDATE communication_messages
                SET room_id = %s
                WHERE channel = 'chat' AND room_id IS NULL
                """,
                (global_room_id,),
            )

        cursor.execute(
            """
            UPDATE communication_messages
            SET audience_label = 'Public'
            WHERE channel = 'announcement'
              AND (audience_label IS NULL OR audience_label = '')
            """
        )

        cursor.execute(
            """
            INSERT IGNORE INTO communication_message_recipients (message_id, user_id, recipient_type)
            SELECT m.id,
                   rm.user_id,
                   CASE
                       WHEN cr.room_type = 'direct' THEN 'direct'
                       WHEN cr.room_type = 'group' THEN 'group'
                       ELSE 'public'
                   END as recipient_type
            FROM communication_messages m
            INNER JOIN communication_chat_rooms cr ON cr.id = m.room_id
            INNER JOIN communication_chat_room_members rm ON rm.room_id = cr.id
            WHERE m.channel = 'chat'
            """
        )

        cursor.execute(
            """
            INSERT IGNORE INTO communication_message_recipients (message_id, user_id, recipient_type)
            SELECT m.id, u.id, 'public'
            FROM communication_messages m
            INNER JOIN users u ON u.is_active = TRUE
            WHERE m.channel = 'announcement'
              AND COALESCE(m.audience_label, 'Public') = 'Public'
            """
        )

        get_db_connection().commit()
        MESSAGING_SCHEMA_READY = True
        return True
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.warning(f"Messaging schema check failed: {exc}")
        return False
    finally:
        if cursor is not None:
            cursor.close()


def run_data_retention_job():
    """Archive old audit data and prune expired telemetry records."""
    global LAST_RETENTION_JOB_RUN_AT

    now = datetime.now()
    if LAST_RETENTION_JOB_RUN_AT and (now - LAST_RETENTION_JOB_RUN_AT) < timedelta(minutes=RETENTION_JOB_INTERVAL_MINUTES):
        return

    LAST_RETENTION_JOB_RUN_AT = now
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs_archive (
                id INT PRIMARY KEY,
                user_id INT,
                username VARCHAR(100),
                action VARCHAR(100) NOT NULL,
                resource VARCHAR(100) NOT NULL,
                details TEXT,
                ip_address VARCHAR(45),
                location VARCHAR(255),
                timestamp TIMESTAMP,
                status VARCHAR(50) DEFAULT 'success',
                attended TINYINT(1) DEFAULT 0,
                attended_by INT NULL,
                attended_at TIMESTAMP NULL,
                archived_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_archive_timestamp (timestamp),
                INDEX idx_archive_action (action)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)

        audit_cutoff = now - timedelta(days=AUDIT_LOG_RETENTION_DAYS)
        attendance_ready = ensure_audit_attendance_schema()
        if attendance_ready:
            cursor.execute(
                """
                INSERT IGNORE INTO audit_logs_archive
                    (id, user_id, username, action, resource, details, ip_address, location, timestamp,
                     status, attended, attended_by, attended_at, archived_at)
                SELECT al.id, al.user_id, al.username, al.action, al.resource, al.details, al.ip_address, al.location, al.timestamp,
                       al.status,
                       CASE WHEN aae.audit_log_id IS NULL THEN 0 ELSE 1 END,
                       aae.attended_by,
                       aae.attended_at,
                       %s
                FROM audit_logs al
                LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
                WHERE al.timestamp < %s
                """,
                (now, audit_cutoff),
            )
        else:
            cursor.execute(
                """
                INSERT IGNORE INTO audit_logs_archive
                    (id, user_id, username, action, resource, details, ip_address, location, timestamp,
                     status, attended, attended_by, attended_at, archived_at)
                SELECT id, user_id, username, action, resource, details, ip_address, location, timestamp,
                       status, 0, NULL, NULL, %s
                FROM audit_logs
                WHERE timestamp < %s
                """,
                (now, audit_cutoff),
            )

        cursor.execute("DELETE FROM audit_logs WHERE timestamp < %s", (audit_cutoff,))

        login_attempt_cutoff = now - timedelta(days=LOGIN_ATTEMPT_RETENTION_DAYS)
        cursor.execute("DELETE FROM login_attempts WHERE attempt_time < %s", (login_attempt_cutoff,))

        session_cutoff = now - timedelta(days=SESSION_RECORD_RETENTION_DAYS)
        cursor.execute(
            """
            DELETE FROM user_sessions
            WHERE (terminated_at IS NOT NULL AND terminated_at < %s)
               OR expires_at < %s
            """,
            (session_cutoff, session_cutoff),
        )
        get_db_connection().commit()
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.warning(f"Retention job failed: {exc}")
    finally:
        if cursor is not None:
            cursor.close()


def get_request_location():
    """Resolve best-effort location value for audit records."""
    header_location = request.headers.get('X-Location') or request.headers.get('X-Branch')
    if isinstance(header_location, str) and header_location.strip():
        return sanitize_input(header_location)
    return session.get('branch') or session.get('department') or 'Unknown'


def session_token_digest(token):
    return hashlib.sha256((token or '').encode('utf-8')).hexdigest()


def create_session_record(user_id):
    """Persist server-side session record for authentication tracing."""
    session_token = uuid4().hex
    token_digest = session_token_digest(session_token)
    session_id = uuid4().hex
    expires_at = datetime.now() + timedelta(minutes=DEFAULT_SESSION_TIMEOUT_MINUTES)
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            INSERT INTO user_sessions (session_id, user_id, token, expires_at)
            VALUES (%s, %s, %s, %s)
        """, (session_id, user_id, token_digest, expires_at))
        get_db_connection().commit()
        session['session_token'] = session_token
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.error(f"Failed to create session record: {exc}")
        session['session_token'] = session_token
    finally:
        if cursor is not None:
            cursor.close()


def terminate_session_record():
    """Mark active server-side session as terminated."""
    session_token = session.get('session_token')
    if not session_token:
        return
    token_digest = session_token_digest(session_token)
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            UPDATE user_sessions
            SET terminated_at = %s
            WHERE token = %s AND terminated_at IS NULL
        """, (datetime.now(), token_digest))
        get_db_connection().commit()
    except Exception as exc:
        audit_logger.error(f"Failed to terminate session record: {exc}")
    finally:
        if cursor is not None:
            cursor.close()

@app.teardown_appcontext
def close_fallback_connection(exception):
    """Close per-request fallback MySQL connection if one was created."""
    connection = g.pop('mysql_fallback_connection', None)
    if connection is not None:
        connection.close()

# Configure logging for audit trails with daily rotation.
audit_logger = logging.getLogger('audit')
if not audit_logger.handlers:
    audit_logger.setLevel(logging.INFO)
    audit_log_file = os.environ.get('AUDIT_LOG_FILE', os.path.join(app.root_path, 'audit.log'))
    backup_days = int(os.environ.get('AUDIT_LOG_BACKUP_DAYS', '30'))
    rotating_handler = TimedRotatingFileHandler(
        audit_log_file,
        when='midnight',
        backupCount=backup_days,
        encoding='utf-8',
    )
    rotating_handler.setFormatter(logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
    audit_logger.addHandler(rotating_handler)
    audit_logger.propagate = False

# ============================================================================
# SECURITY DECORATORS
# ============================================================================

def login_required(f):
    """Decorator to check if user is logged in"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'loggedin' not in session:
            flash('Please login first', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(*roles):
    """Decorator to check user roles for authorization"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'loggedin' not in session:
                flash('Please login first', 'warning')
                return redirect(url_for('login'))
            user_role = normalize_role(session.get('role'))
            if not user_has_role(user_role, *roles):
                audit_logger.warning(f"Unauthorized access attempt by {session.get('username')} to {request.path}")
                flash('You do not have permission to access this page', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def redact_sensitive_log_details(details):
    safe_details = str(details or '')
    if len(safe_details) > 800:
        safe_details = f"{safe_details[:800]}..."
    for pattern in SENSITIVE_AUDIT_PATTERNS:
        if pattern.groups:
            safe_details = pattern.sub(lambda match: f"{match.group(1)}=[REDACTED]", safe_details)
        else:
            safe_details = pattern.sub('[REDACTED]', safe_details)
    return safe_details

def audit_log(action, resource, details=''):
    """Log all user actions for audit trail"""
    username = session.get('username', 'unknown')
    raw_user_id = session.get('id')
    user_id = None
    if isinstance(raw_user_id, int):
        user_id = raw_user_id
    elif isinstance(raw_user_id, str) and raw_user_id.isdigit():
        user_id = int(raw_user_id)

    timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    location = get_request_location()
    ip_address = request.remote_addr or 'unknown'
    sanitized_details = redact_sensitive_log_details(details)
    log_message = (
        f"User: {username} (ID: {user_id}) | Action: {action} | Resource: {resource} "
        f"| Details: {sanitized_details} | IP: {ip_address} | Location: {location}"
    )
    audit_logger.info(log_message)

    # Never block the request lifecycle if audit persistence fails.
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            INSERT INTO audit_logs (user_id, username, action, resource, details, ip_address, location, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """, (user_id, username, action, resource, sanitized_details, ip_address, location, timestamp))
        get_db_connection().commit()
    except Exception as exc:
        try:
            get_db_connection().rollback()
        except Exception:
            pass
        audit_logger.error(f"Failed to persist audit log: {exc}")
    finally:
        if cursor is not None:
            cursor.close()

# ============================================================================
# VALIDATION FUNCTIONS
# ============================================================================

def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_password(password):
    """Validate password strength"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters"
    if not re.search(r'[A-Z]', password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r'[a-z]', password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r'[0-9]', password):
        return False, "Password must contain at least one digit"
    return True, "Password is strong"

def sanitize_input(data):
    """Sanitize user input to prevent SQL injection and XSS"""
    if isinstance(data, str):
        # Remove potentially dangerous characters
        data = data.strip()
        # HTML encoding
        data = data.replace('<', '&lt;').replace('>', '&gt;')
        data = data.replace('"', '&quot;').replace("'", '&#x27;')
    return data


def clear_authenticated_session():
    """Clear all authenticated session artifacts."""
    session.pop('loggedin', None)
    session.pop('id', None)
    session.pop('username', None)
    session.pop('surname', None)
    session.pop('email', None)
    session.pop('role', None)
    session.pop('department', None)
    session.pop('branch', None)
    session.pop('session_token', None)


def record_login_attempt(email, success):
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            """
            INSERT INTO login_attempts (email, ip_address, attempt_time, success)
            VALUES (%s, %s, %s, %s)
            """,
            (email, request.remote_addr or 'unknown', datetime.now(), bool(success)),
        )
        get_db_connection().commit()
    except Exception as exc:
        audit_logger.warning(f"Unable to record login attempt: {exc}")
    finally:
        if cursor is not None:
            cursor.close()


def is_login_temporarily_locked(email):
    cursor = None
    try:
        window_start = datetime.now() - timedelta(minutes=LOGIN_ATTEMPT_WINDOW_MINUTES)
        lockout_start = datetime.now() - timedelta(minutes=LOGIN_LOCKOUT_MINUTES)
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            """
            SELECT COUNT(*) as failed_attempts, MAX(attempt_time) as latest_attempt
            FROM login_attempts
            WHERE email = %s
              AND ip_address = %s
              AND success = FALSE
              AND attempt_time >= %s
            """,
            (email, request.remote_addr or 'unknown', window_start),
        )
        result = cursor.fetchone() or {'failed_attempts': 0, 'latest_attempt': None}
        failed_attempts = int(result.get('failed_attempts') or 0)
        latest_attempt = result.get('latest_attempt')

        return failed_attempts >= MAX_LOGIN_ATTEMPTS and latest_attempt and latest_attempt >= lockout_start
    except Exception as exc:
        audit_logger.warning(f"Login lockout check failed: {exc}")
        return False
    finally:
        if cursor is not None:
            cursor.close()


def record_consent(user_id, consent_type, given=True):
    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute(
            """
            INSERT INTO consent_logs (user_id, consent_type, given, timestamp, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                user_id,
                consent_type,
                bool(given),
                datetime.now(),
                request.remote_addr or 'unknown',
                (request.user_agent.string or '')[:500],
            ),
        )
        get_db_connection().commit()
    except Exception as exc:
        audit_logger.warning(f"Consent log insert failed: {exc}")
    finally:
        if cursor is not None:
            cursor.close()


@app.before_request
def enforce_https_transport():
    """Redirect clear-text traffic to HTTPS when enabled by configuration."""
    if not ENFORCE_HTTPS:
        return None
    if request.endpoint == 'static':
        return None
    if request_targets_localhost():
        return None
    if request_uses_secure_transport():
        return None

    secure_url = request.url.replace('http://', 'https://', 1)
    return redirect(secure_url, code=301)


@app.before_request
def csrf_protect():
    """Validate CSRF token for all state-changing requests."""
    if request.method in ['GET', 'HEAD', 'OPTIONS', 'TRACE']:
        return None
    if request.endpoint == 'static':
        return None

    submitted_token = request.form.get(CSRF_FIELD_NAME) or request.headers.get(CSRF_HEADER_NAME)
    if validate_csrf_token(submitted_token):
        return None

    audit_logger.warning(
        f"CSRF validation failed for endpoint={request.endpoint} user={session.get('username')} ip={request.remote_addr}"
    )
    audit_log('CSRF_INVALID', request.endpoint or 'unknown', 'Invalid or missing CSRF token')

    if request.accept_mimetypes.accept_json and not request.accept_mimetypes.accept_html:
        return jsonify({'success': False, 'message': 'Invalid request token.'}), 400

    flash('Your form token is invalid or expired. Please try again.', 'warning')
    fallback_route = 'dashboard' if session.get('loggedin') else 'login'
    return redirect(request.referrer or url_for(fallback_route))


@app.after_request
def apply_security_headers(response):
    """Attach baseline security headers to all responses."""
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(self), camera=()'
    response.headers['Cache-Control'] = 'no-store, max-age=0'
    response.headers['Pragma'] = 'no-cache'

    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com 'unsafe-inline'; "
        "style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com 'unsafe-inline'; "
        "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com data:; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )

    if request_uses_secure_transport():
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'

    return response

# ============================================================================
# AUTHENTICATION ROUTES
# ============================================================================

@app.route('/')
def index():
    """Home page"""
    if 'loggedin' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration with validation"""
    msg = ''
    if request.method == 'POST' and 'username' in request.form and 'password' in request.form and 'email' in request.form:
        username = sanitize_input(request.form.get('username'))
        surname = sanitize_input(request.form.get('surname'))
        password = request.form.get('password')
        email = sanitize_input(request.form.get('email'))
        phone_number = sanitize_input(request.form.get('phone_number'))
        department = sanitize_input(request.form.get('department'))
        branch = sanitize_input(request.form.get('branch')) or 'Head Office'
        consent_given = request.form.get('agree') == 'on'
        
        # Validation
        if not username or not password or not email:
            msg = 'Please fill out the form!'
        elif not validate_email(email):
            msg = 'Invalid email format!'
        elif not consent_given:
            msg = 'You must consent to data processing to create an account.'
        else:
            is_strong, message = validate_password(password)
            if not is_strong:
                msg = message
        
        if not msg:
            cursor = None
            try:
                cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
                cursor.execute('SELECT id FROM users WHERE email = %s', (email,))
                account = cursor.fetchone()

                if account:
                    msg = 'Email already exists!'
                else:
                    hashed_password = hash_password(password)
                    encrypted_phone = encrypt_sensitive_value(phone_number)
                    cursor.execute("""
                        INSERT INTO users
                        (username, surname, email, password, role, department, branch, phone_number, status, is_active, created_at)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """, (
                        username,
                        surname or None,
                        email,
                        hashed_password,
                        'employee',
                        department or None,
                        branch,
                        encrypted_phone,
                        'inactive',
                        False,
                        datetime.now()
                    ))
                    get_db_connection().commit()

                    user_id = cursor.lastrowid
                    record_consent(user_id, 'terms_and_data_processing', True)
                    audit_log('REGISTER', 'user', f'New user registered (pending activation): {username}')

                    notify_admin_new_registration(
                        username=username,
                        surname=surname,
                        email=email,
                        department=department,
                        branch=branch,
                    )

                    msg = 'Registration submitted. Please wait for administrator activation before login.'
                    flash(msg, 'success')
                    return redirect(url_for('login'))
            except Exception as exc:
                try:
                    get_db_connection().rollback()
                except Exception:
                    pass
                audit_logger.error(f'Registration failed: {exc}')
                msg = 'Unable to complete registration right now. Please try again later.'
            finally:
                if cursor is not None:
                    cursor.close()
    
    return render_template('register.html', msg=msg)


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    """Request a signed, time-limited password reset link."""
    msg = ''
    if request.method == 'POST':
        email = sanitize_input(request.form.get('email') or '').lower()
        generic_message = 'If an account with that email exists, a password reset link has been sent.'

        cursor = None
        try:
            cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
            cursor.execute(
                """
                SELECT id, username, email, password
                FROM users
                WHERE email = %s
                LIMIT 1
                """,
                (email,),
            )
            account = cursor.fetchone()

            if account and validate_email(email):
                token = generate_password_reset_token(account)
                reset_url = url_for('reset_password_with_token', token=token, _external=True)
                notify_user_password_reset_link(account.get('email'), account.get('username'), reset_url)
                audit_log('PASSWORD_RESET_REQUEST', 'user_account', f'Password reset link requested for {email}')
            else:
                audit_log('PASSWORD_RESET_REQUEST', 'user_account', f'Password reset requested for unknown email: {email}')
        except Exception as exc:
            audit_logger.warning(f"Password reset request handling failed: {exc}")
        finally:
            if cursor is not None:
                cursor.close()

        flash(generic_message, 'info')
        return redirect(url_for('login'))

    return render_template('forgot_password.html', msg=msg)


@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password_with_token(token):
    """Reset password via signed link without exposing account existence details."""
    payload, error_message = decode_password_reset_token(token)
    if not payload:
        flash(error_message, 'warning')
        return redirect(url_for('forgot_password'))

    user_id = int(payload.get('uid') or 0)
    email = str(payload.get('email') or '').strip().lower()
    token_fingerprint = str(payload.get('fp') or '').strip()

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute(
        """
        SELECT id, username, email, password
        FROM users
        WHERE id = %s
        LIMIT 1
        """,
        (user_id,),
    )
    account = cursor.fetchone()

    if not account or str(account.get('email') or '').strip().lower() != email:
        cursor.close()
        flash('This password reset link is invalid. Please request a new one.', 'warning')
        return redirect(url_for('forgot_password'))

    current_fingerprint = password_reset_fingerprint(account.get('password'))
    if current_fingerprint != token_fingerprint:
        cursor.close()
        flash('This password reset link has already been used. Please request a new one.', 'warning')
        return redirect(url_for('forgot_password'))

    if request.method == 'POST':
        new_password = request.form.get('password') or ''
        confirm_password = request.form.get('confirm_password') or ''

        if new_password != confirm_password:
            cursor.close()
            return render_template('reset_password.html', token=token, msg='Passwords do not match.')

        is_strong, message = validate_password(new_password)
        if not is_strong:
            cursor.close()
            return render_template('reset_password.html', token=token, msg=message)

        try:
            hashed_password = hash_password(new_password)
            cursor.execute("UPDATE users SET password = %s WHERE id = %s", (hashed_password, user_id))
            cursor.execute(
                """
                UPDATE user_sessions
                SET terminated_at = %s
                WHERE user_id = %s AND terminated_at IS NULL
                """,
                (datetime.now(), user_id),
            )
            get_db_connection().commit()
            audit_log('PASSWORD_RESET', 'user_account', f"Password reset completed for user {account.get('username')} ({user_id})")
            flash('Your password has been reset successfully. Please sign in.', 'success')
            cursor.close()
            return redirect(url_for('login'))
        except Exception as exc:
            try:
                get_db_connection().rollback()
            except Exception:
                pass
            audit_logger.error(f"Password reset update failed: {exc}")
            cursor.close()
            return render_template('reset_password.html', token=token, msg='Unable to reset password right now. Please try again.')

    cursor.close()
    return render_template('reset_password.html', token=token, msg='')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login with audit logging"""
    msg = ''
    contact_admin_email = ''
    if request.method == 'POST' and 'email' in request.form and 'password' in request.form:
        email = sanitize_input(request.form.get('email'))
        password = request.form.get('password')

        if is_login_temporarily_locked(email):
            msg = 'Too many failed login attempts. Please wait and try again.'
            audit_log('LOGIN_BLOCKED', 'session', f'Login temporarily locked for email: {email}')
            return render_template('login.html', msg=msg, contact_admin_email=contact_admin_email)

        cursor = None
        try:
            cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
            cursor.execute('SELECT * FROM users WHERE email = %s', (email,))
            account = cursor.fetchone()

            if account and verify_password(account.get('password'), password):
                account_status = str(account.get('status') or 'active').lower()
                if not account.get('is_active') or account_status != 'active':
                    msg = 'Your account is not active yet. Please contact admin to activate your account.'
                    record_login_attempt(email, False)
                    audit_log('LOGIN_BLOCKED', 'session', f'Inactive account login attempt: {email}')
                    notify_admin_inactive_login_attempt(email)
                    contact_admin_email = get_primary_admin_contact_email()
                else:
                    # Migrate legacy password hashes to bcrypt at successful login.
                    if not is_bcrypt_hash(account.get('password')):
                        cursor.execute('UPDATE users SET password = %s WHERE id = %s', (hash_password(password), account['id']))

                    session.clear()
                    session['loggedin'] = True
                    session['id'] = account['id']
                    session['username'] = account['username']
                    session['surname'] = account.get('surname')
                    session['email'] = account['email']
                    session['role'] = normalize_role(account.get('role'))
                    session['department'] = account.get('department')
                    session['branch'] = account.get('branch')
                    generate_csrf_token()

                    create_session_record(account['id'])
                    record_login_attempt(email, True)
                    audit_log('LOGIN', 'session', 'User logged in successfully')

                    cursor.execute('UPDATE users SET last_login = %s WHERE id = %s', (datetime.now(), account['id']))
                    get_db_connection().commit()

                    flash(f'Welcome back, {account["username"]}!', 'success')
                    return redirect(url_for('dashboard'))
            else:
                msg = 'Invalid email or password!'
                record_login_attempt(email, False)
                audit_log('LOGIN_FAILED', 'session', f'Failed login attempt with email: {email}')
        except Exception as exc:
            audit_logger.error(f'Login error: {exc}')
            msg = 'Unable to login right now. Please try again shortly.'
        finally:
            if cursor is not None:
                cursor.close()
    
    return render_template('login.html', msg=msg, contact_admin_email=contact_admin_email)

@app.route('/logout', methods=['GET', 'POST'])
def logout():
    """User logout with audit logging"""
    audit_log('LOGOUT', 'session', 'User logged out')
    terminate_session_record()
    clear_authenticated_session()
    flash('You have been logged out.', 'info')
    response = redirect(url_for('login'))
    response.delete_cookie(app.config.get('SESSION_COOKIE_NAME', 'session'))
    return response

# ============================================================================
# DASHBOARD & MAIN ROUTES
# ============================================================================

@app.route('/dashboard')
@login_required
def dashboard():
    """User dashboard - shows role-specific information"""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    user_id = int(session.get('id') or 0)
    role = normalize_role(session.get('role'))
    admin_data = None
    department_scope = session.get('department')
    role_chart_data = {
        'employee': {},
        'line_manager': {},
        'finance_manager': {},
        'audit_officer': {},
    }
    dashboard_extras = {
        'global': {
            'action_center': [],
            'notifications': [],
            'sla_buckets': {'fresh': 0, 'watch': 0, 'breach': 0},
            'search_targets': [],
            'widget_keys': [
                'action_center',
                'notification_inbox',
                'sla_timer',
                'smart_search',
                'role_options',
            ],
            'widget_options': [
                {'key': 'smart_search', 'label': 'Smart Search'},
                {'key': 'action_center', 'label': 'Action Center'},
                {'key': 'notification_inbox', 'label': 'Notification Inbox'},
                {'key': 'sla_timer', 'label': 'SLA Timers'},
                {'key': 'role_options', 'label': 'Role Options'},
            ],
        },
        'employee': {
            'eta_requests': [],
            'monthly_allowance': 3000.0,
            'month_spend': 0.0,
            'allowance_used_percent': 0.0,
            'category_spend': [],
            'draft_reminders': 0,
            'compliance_score': 100.0,
            'approved_count': 0,
            'rejected_count': 0,
            'receipt_quality_percent': 100.0,
            'missing_receipts': 0,
            'with_receipts': 0,
        },
        'line_manager': {
            'department_budget': 0.0,
            'month_spend': 0.0,
            'last_month_spend': 0.0,
            'budget_variance': 0.0,
            'employee_aging': [],
            'project_aging': [],
            'delegation': {'active': False, 'delegate_to': '', 'delegate_until': ''},
            'low_risk_pending_count': 0,
            'repeat_reasons': [],
        },
        'finance_manager': {
            'pending_pipeline': 0.0,
            'approved_month': 0.0,
            'forecast_30_days': 0.0,
            'duplicate_claims': [],
            'vat_eligible_total': 0.0,
            'vat_eligible_count': 0,
            'month_close_checklist': [],
            'cost_center_variance': [],
        },
        'audit_officer': {
            'activity_heatmap': [],
            'unattended_buckets': {'under_24h': 0, 'between_24h_72h': 0, 'over_72h': 0},
            'risk_scorecard': [],
            'integrity_monitor': {
                'archive_table_ready': False,
                'archived_rows': 0,
                'active_old_logs': 0,
                'log_file_exists': False,
                'rotation_backups': 0,
            },
            'top_risky_entities': [],
        },
        'administrator': {
            'access_governance': {
                'total_users': 0,
                'privileged_users': 0,
                'inactive_privileged': 0,
                'stale_privileged': 0,
            },
            'security_posture': {
                'failed_attempts_24h': 0,
                'blocked_logins_24h': 0,
                'csrf_invalid_24h': 0,
                'live_sessions': 0,
            },
            'retention_monitor': {
                'archived_rows': 0,
                'active_old_logs': 0,
                'last_retention_run': '',
            },
            'privacy_monitor': {
                'consent_total': 0,
                'consent_granted': 0,
                'consent_30d': 0,
                'data_access_30d': 0,
            },
            'config_drift_alerts': [],
        },
    }

    def add_action_item(title, detail, level='info', link='dashboard'):
        dashboard_extras['global']['action_center'].append({
            'title': title,
            'detail': detail,
            'level': level,
            'link': link,
        })
    
    # Get statistics based on role
    if role == 'employee':
        # Employee sees their own expenses
        cursor.execute("""
            SELECT COUNT(*) as total_expenses, 
                   SUM(amount) as total_amount,
                   status FROM expenses 
            WHERE user_id = %s GROUP BY status
        """, (user_id,))
        stats = cursor.fetchall()
        
    elif role == 'line_manager':
        # Line manager sees department expenses to review
        cursor.execute("""
            SELECT COUNT(*) as pending_count,
                   COALESCE(SUM(amount), 0) as pending_amount
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            WHERE e.status = 'pending' AND COALESCE(e.department, u.department) = %s
        """, (session.get('department'),))
        pending = cursor.fetchone() or {'pending_count': 0, 'pending_amount': 0}
        pending['pending_count'] = int(pending.get('pending_count') or 0)
        pending['pending_amount'] = float(pending.get('pending_amount') or 0)

        cursor.execute("""
            SELECT COUNT(*) as reviewed_count
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            WHERE e.status IN ('approved', 'rejected') AND COALESCE(e.department, u.department) = %s
        """, (session.get('department'),))
        reviewed = cursor.fetchone() or {'reviewed_count': 0}
        pending['reviewed_count'] = int(reviewed.get('reviewed_count') or 0)
        stats = [pending]

    elif role == 'finance_manager':
        # Finance manager performs final approvals for escalated/high-value requests
        cursor.execute("""
            SELECT COUNT(*) as pending_count,
                   COALESCE(SUM(amount), 0) as pending_amount
            FROM expenses
            WHERE status = 'pending'
        """)
        pending = cursor.fetchone() or {'pending_count': 0, 'pending_amount': 0}

        cursor.execute("""
            SELECT COUNT(*) as escalated_count,
                   COALESCE(SUM(amount), 0) as escalated_amount
            FROM expenses
            WHERE status = 'pending' AND amount >= %s
        """, (FINANCE_APPROVAL_THRESHOLD,))
        escalated = cursor.fetchone() or {'escalated_count': 0, 'escalated_amount': 0}

        stats = [{
            'pending_count': int(pending.get('pending_count') or 0),
            'pending_amount': float(pending.get('pending_amount') or 0),
            'escalated_count': int(escalated.get('escalated_count') or 0),
            'escalated_amount': float(escalated.get('escalated_amount') or 0),
        }]

    elif role == 'audit_officer':
        # Audit officer sees compliance-focused summary metrics
        cursor.execute("SELECT COUNT(*) as total_logs FROM audit_logs")
        logs_summary = cursor.fetchone() or {'total_logs': 0}

        cursor.execute("SELECT COUNT(*) as failed_logins FROM audit_logs WHERE action = 'LOGIN_FAILED'")
        failed_summary = cursor.fetchone() or {'failed_logins': 0}

        cursor.execute("SELECT COUNT(*) as expense_events FROM audit_logs WHERE resource LIKE 'expense%' OR resource = 'expenses_list'")
        expense_summary = cursor.fetchone() or {'expense_events': 0}

        stats = [{
            'total_logs': int(logs_summary.get('total_logs') or 0),
            'failed_logins': int(failed_summary.get('failed_logins') or 0),
            'expense_events': int(expense_summary.get('expense_events') or 0),
        }]
        
    else:  # administrator
        now = datetime.now()
        default_start_date = datetime(now.year, now.month, 1).date()
        default_end_date = now.date()

        from_date_raw = (request.args.get('from_date') or '').strip()
        to_date_raw = (request.args.get('to_date') or '').strip()

        filter_start_date = default_start_date
        filter_end_date = default_end_date
        invalid_range = False

        if from_date_raw:
            try:
                filter_start_date = datetime.strptime(from_date_raw, '%Y-%m-%d').date()
            except ValueError:
                invalid_range = True

        if to_date_raw:
            try:
                filter_end_date = datetime.strptime(to_date_raw, '%Y-%m-%d').date()
            except ValueError:
                invalid_range = True

        if invalid_range or filter_start_date > filter_end_date:
            flash('Invalid date range selected. Showing the current month instead.', 'warning')
            filter_start_date = default_start_date
            filter_end_date = default_end_date

        selected_from_date = filter_start_date.strftime('%Y-%m-%d')
        selected_to_date = filter_end_date.strftime('%Y-%m-%d')

        cursor.execute("""
            SELECT COUNT(*) as total_expenses,
                   COALESCE(SUM(amount), 0) as total_amount
            FROM expenses
            WHERE DATE(expense_date) BETWEEN %s AND %s
        """, (selected_from_date, selected_to_date))
        summary = cursor.fetchone() or {'total_expenses': 0, 'total_amount': 0}
        summary['total_expenses'] = int(summary.get('total_expenses') or 0)
        summary['total_amount'] = float(summary.get('total_amount') or 0)
        stats = [summary]

        # Request volume trend for the selected period
        cursor.execute("""
            SELECT DATE_FORMAT(expense_date, '%%Y-%%m') as period,
                   COUNT(*) as total
            FROM expenses
            WHERE DATE(expense_date) BETWEEN %s AND %s
            GROUP BY DATE_FORMAT(expense_date, '%%Y-%%m')
            ORDER BY period
        """, (selected_from_date, selected_to_date))
        trend_rows = cursor.fetchall()
        trend_map = {row['period']: int(row['total'] or 0) for row in trend_rows}

        trend_labels = []
        trend_values = []
        trend_month = datetime(filter_start_date.year, filter_start_date.month, 1)
        trend_end_month = datetime(filter_end_date.year, filter_end_date.month, 1)

        while trend_month <= trend_end_month:
            period = trend_month.strftime('%Y-%m')
            trend_labels.append(trend_month.strftime('%b'))
            trend_values.append(trend_map.get(period, 0))
            if trend_month.month == 12:
                trend_month = datetime(trend_month.year + 1, 1, 1)
            else:
                trend_month = datetime(trend_month.year, trend_month.month + 1, 1)

        if not trend_labels:
            trend_labels = [filter_start_date.strftime('%b')]
            trend_values = [0]

        # Category distribution
        cursor.execute("""
            SELECT COALESCE(category, 'Unspecified') as category, COUNT(*) as total
            FROM expenses
            WHERE DATE(expense_date) BETWEEN %s AND %s
            GROUP BY category
            ORDER BY total DESC
            LIMIT 5
        """, (selected_from_date, selected_to_date))
        category_rows = cursor.fetchall()
        category_breakdown = [
            {'category': row['category'] or 'Unspecified', 'total': int(row['total'] or 0)}
            for row in category_rows
        ]

        # Requests by employee
        cursor.execute("""
            SELECT u.username, COUNT(*) as total
            FROM expenses e
            JOIN users u ON u.id = e.user_id
            WHERE DATE(e.expense_date) BETWEEN %s AND %s
            GROUP BY u.username
            ORDER BY total DESC
            LIMIT 5
        """, (selected_from_date, selected_to_date))
        employee_rows = cursor.fetchall()
        employee_breakdown = [
            {'username': row['username'] or 'Unknown', 'total': int(row['total'] or 0)}
            for row in employee_rows
        ]

        # Queue status
        cursor.execute("""
            SELECT status, COUNT(*) as total, COALESCE(SUM(amount), 0) as amount
            FROM expenses
            WHERE DATE(expense_date) BETWEEN %s AND %s
            GROUP BY status
        """, (selected_from_date, selected_to_date))
        status_rows = cursor.fetchall()
        status_map = {
            'pending': {'count': 0, 'amount': 0.0},
            'approved': {'count': 0, 'amount': 0.0},
            'rejected': {'count': 0, 'amount': 0.0},
        }
        for row in status_rows:
            status_key = (row.get('status') or '').lower()
            if status_key in status_map:
                status_map[status_key]['count'] = int(row.get('total') or 0)
                status_map[status_key]['amount'] = float(row.get('amount') or 0)

        # Pending requests table
        cursor.execute("""
            SELECT e.id,
                   u.username as employee,
                   COALESCE(e.department, u.department) as department,
                   e.expense_date,
                   e.title,
                   e.amount,
                   e.status
            FROM expenses e
            JOIN users u ON u.id = e.user_id
            WHERE e.status = 'pending'
              AND DATE(e.expense_date) BETWEEN %s AND %s
            ORDER BY e.created_at DESC
            LIMIT 8
        """, (selected_from_date, selected_to_date))
        pending_requests = cursor.fetchall()
        for request_row in pending_requests:
            request_row['amount'] = float(request_row.get('amount') or 0)

        # Budget gauge uses selected-period spend against a dynamic baseline
        total_spend = float(summary.get('total_amount') or 0)
        budget_limit = max(25000.0, total_spend + 10000.0)
        budget_remaining = max(budget_limit - total_spend, 0.0)
        budget_used = min(total_spend, budget_limit)
        budget_remaining_percent = (budget_remaining / budget_limit * 100.0) if budget_limit else 0.0

        total_requests = summary['total_expenses']
        approval_percent = (status_map['approved']['count'] / total_requests * 100.0) if total_requests else 0.0
        date_range = f"{filter_start_date.strftime('%b %d, %Y')} - {filter_end_date.strftime('%b %d, %Y')}"

        category_colors = ['#2a86b8', '#2baab1', '#f2c94c', '#e36159', '#8e67d9']
        status_colors = ['#f2c94c', '#2ecc71', '#e36159']

        admin_data = {
            'date_range': date_range,
            'from_date': selected_from_date,
            'to_date': selected_to_date,
            'has_custom_range': bool(from_date_raw or to_date_raw),
            'trend_labels': trend_labels,
            'trend_values': trend_values,
            'category_labels': [row['category'] for row in category_breakdown],
            'category_values': [row['total'] for row in category_breakdown],
            'category_breakdown': category_breakdown,
            'category_colors': category_colors,
            'employee_labels': [row['username'] for row in employee_breakdown],
            'employee_values': [row['total'] for row in employee_breakdown],
            'status_labels': ['Pending', 'Approved', 'Rejected'],
            'status_values': [
                status_map['pending']['count'],
                status_map['approved']['count'],
                status_map['rejected']['count']
            ],
            'status_amounts': [
                status_map['pending']['amount'],
                status_map['approved']['amount'],
                status_map['rejected']['amount']
            ],
            'status_colors': status_colors,
            'pending_requests': pending_requests,
            'budget_limit': budget_limit,
            'budget_remaining': budget_remaining,
            'budget_used': budget_used,
            'budget_remaining_percent': round(budget_remaining_percent, 2),
            'approval_percent': round(approval_percent, 2),
            'total_requests': total_requests,
        }

    # Dashboard option pack (action center, notifications, SLA, role-specific analytics)
    try:
        # Personal notification inbox
        if role in ['administrator', 'audit_officer']:
            cursor.execute("""
                SELECT action, resource, details, timestamp
                FROM audit_logs
                ORDER BY timestamp DESC
                LIMIT 8
            """)
        else:
            cursor.execute("""
                SELECT action, resource, details, timestamp
                FROM audit_logs
                WHERE user_id = %s
                ORDER BY timestamp DESC
                LIMIT 8
            """, (user_id,))

        notifications = []
        for row in cursor.fetchall():
            details = (row.get('details') or '').strip()
            if len(details) > 90:
                details = f"{details[:87]}..."
            notifications.append({
                'action': row.get('action') or 'UPDATE',
                'resource': row.get('resource') or 'system',
                'details': details or 'No details available',
                'timestamp': row.get('timestamp'),
            })
        dashboard_extras['global']['notifications'] = notifications

        # Smart search targets
        search_targets = []
        if role == 'employee':
            cursor.execute("""
                SELECT id, title
                FROM expenses
                WHERE user_id = %s
                ORDER BY created_at DESC
                LIMIT 8
            """, (user_id,))
        elif role == 'line_manager':
            cursor.execute("""
                SELECT e.id, e.title
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE COALESCE(e.department, u.department) = %s
                ORDER BY e.created_at DESC
                LIMIT 8
            """, (department_scope,))
        else:
            cursor.execute("""
                SELECT id, title
                FROM expenses
                ORDER BY created_at DESC
                LIMIT 10
            """)

        for row in cursor.fetchall():
            expense_id = int(row.get('id') or 0)
            if expense_id <= 0:
                continue
            title = row.get('title') or 'Untitled Expense'
            search_targets.append({
                'type': 'expense',
                'label': f"Expense #{expense_id} - {title}",
                'url': url_for('view_expense_detail', expense_id=expense_id),
            })

        cursor.execute("""
            SELECT id, project_name
            FROM projects
            ORDER BY updated_at DESC
            LIMIT 6
        """)
        for row in cursor.fetchall():
            project_name = row.get('project_name') or 'Unnamed Project'
            search_targets.append({
                'type': 'project',
                'label': f"Project - {project_name}",
                'url': url_for('manage_projects'),
            })

        if role in ['administrator', 'audit_officer']:
            cursor.execute("""
                SELECT action, resource
                FROM audit_logs
                ORDER BY timestamp DESC
                LIMIT 6
            """)
            for row in cursor.fetchall():
                search_targets.append({
                    'type': 'audit',
                    'label': f"Audit - {row.get('action') or 'UPDATE'} on {row.get('resource') or 'system'}",
                    'url': url_for('view_audit_logs'),
                })
            search_targets.append({
                'type': 'financial',
                'label': 'Financial Audit - Budget, anomaly, and duplicate checks',
                'url': url_for('view_financial_audit'),
            })

        if role == 'administrator':
            cursor.execute("""
                SELECT id, username
                FROM users
                ORDER BY updated_at DESC
                LIMIT 6
            """)
            for row in cursor.fetchall():
                search_targets.append({
                    'type': 'user',
                    'label': f"User - {row.get('username') or 'Unknown'}",
                    'url': url_for('manage_users'),
                })

        dashboard_extras['global']['search_targets'] = search_targets

        # SLA timers
        if role == 'audit_officer':
            attendance_ready = ensure_audit_attendance_schema()
            suspicious_placeholders = ', '.join(['%s'] * len(SUSPICIOUS_AUDIT_ACTIONS))
            if attendance_ready:
                cursor.execute(f"""
                    SELECT
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) <= 24 THEN 1 ELSE 0 END) as fresh,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) BETWEEN 25 AND 72 THEN 1 ELSE 0 END) as watch,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) > 72 THEN 1 ELSE 0 END) as breach
                    FROM audit_logs al
                    LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
                    WHERE al.action IN ({suspicious_placeholders})
                      AND aae.audit_log_id IS NULL
                """, SUSPICIOUS_AUDIT_ACTIONS)
            else:
                cursor.execute(f"""
                    SELECT
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) <= 24 THEN 1 ELSE 0 END) as fresh,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) BETWEEN 25 AND 72 THEN 1 ELSE 0 END) as watch,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) > 72 THEN 1 ELSE 0 END) as breach
                    FROM audit_logs
                    WHERE action IN ({suspicious_placeholders})
                """, SUSPICIOUS_AUDIT_ACTIONS)
        elif role == 'employee':
            cursor.execute("""
                SELECT
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) <= 2 THEN 1 ELSE 0 END) as fresh,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) BETWEEN 3 AND 5 THEN 1 ELSE 0 END) as watch,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) > 5 THEN 1 ELSE 0 END) as breach
                FROM expenses
                WHERE status = 'pending' AND user_id = %s
            """, (user_id,))
        elif role == 'line_manager':
            cursor.execute("""
                SELECT
                    SUM(CASE WHEN DATEDIFF(CURDATE(), e.expense_date) <= 2 THEN 1 ELSE 0 END) as fresh,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), e.expense_date) BETWEEN 3 AND 5 THEN 1 ELSE 0 END) as watch,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), e.expense_date) > 5 THEN 1 ELSE 0 END) as breach
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE e.status = 'pending'
                  AND COALESCE(e.department, u.department) = %s
            """, (department_scope,))
        else:
            cursor.execute("""
                SELECT
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) <= 2 THEN 1 ELSE 0 END) as fresh,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) BETWEEN 3 AND 5 THEN 1 ELSE 0 END) as watch,
                    SUM(CASE WHEN DATEDIFF(CURDATE(), expense_date) > 5 THEN 1 ELSE 0 END) as breach
                FROM expenses
                WHERE status = 'pending'
            """)

        sla_row = cursor.fetchone() or {}
        dashboard_extras['global']['sla_buckets'] = {
            'fresh': int(sla_row.get('fresh') or 0),
            'watch': int(sla_row.get('watch') or 0),
            'breach': int(sla_row.get('breach') or 0),
        }

        # Employee options
        if role == 'employee':
            cursor.execute("""
                SELECT setting_value
                FROM security_settings
                WHERE setting_key = 'employee_monthly_allowance'
                LIMIT 1
            """)
            allowance_setting = cursor.fetchone()
            monthly_allowance = 3000.0
            if allowance_setting and allowance_setting.get('setting_value'):
                try:
                    monthly_allowance = float(allowance_setting['setting_value'])
                except (TypeError, ValueError):
                    monthly_allowance = 3000.0

            cursor.execute("""
                SELECT COALESCE(SUM(amount), 0) as month_spend
                FROM expenses
                WHERE user_id = %s
                  AND DATE_FORMAT(expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
            """, (user_id,))
            month_spend = float((cursor.fetchone() or {}).get('month_spend') or 0.0)

            cursor.execute("""
                SELECT COALESCE(category, 'Unspecified') as category,
                       COALESCE(SUM(amount), 0) as total
                FROM expenses
                WHERE user_id = %s
                  AND DATE_FORMAT(expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
                GROUP BY category
                ORDER BY total DESC
                LIMIT 5
            """, (user_id,))
            category_spend = [
                {
                    'category': row.get('category') or 'Unspecified',
                    'total': float(row.get('total') or 0.0),
                }
                for row in cursor.fetchall()
            ]

            cursor.execute("""
                SELECT id, title, amount,
                       DATEDIFF(CURDATE(), expense_date) as days_open
                FROM expenses
                WHERE user_id = %s AND status = 'pending'
                ORDER BY expense_date ASC
                LIMIT 6
            """, (user_id,))
            eta_requests = []
            for row in cursor.fetchall():
                days_open = int(row.get('days_open') or 0)
                eta_requests.append({
                    'id': int(row.get('id') or 0),
                    'title': row.get('title') or 'Untitled Expense',
                    'amount': float(row.get('amount') or 0.0),
                    'days_open': days_open,
                    'eta_days': max(1, 7 - days_open),
                })

            cursor.execute("""
                SELECT
                    SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) as approved_count,
                    SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) as rejected_count
                FROM expenses
                WHERE user_id = %s
            """, (user_id,))
            compliance_row = cursor.fetchone() or {}
            approved_count = int(compliance_row.get('approved_count') or 0)
            rejected_count = int(compliance_row.get('rejected_count') or 0)
            reviewed_total = approved_count + rejected_count
            compliance_score = 100.0 if reviewed_total == 0 else round((approved_count / reviewed_total) * 100.0, 2)

            cursor.execute("""
                SELECT
                    SUM(CASE WHEN status = 'pending' AND receipt_path IS NOT NULL AND receipt_path <> '' THEN 1 ELSE 0 END) as with_receipt,
                    SUM(CASE WHEN status = 'pending' AND (receipt_path IS NULL OR receipt_path = '') THEN 1 ELSE 0 END) as missing_receipt
                FROM expenses
                WHERE user_id = %s
            """, (user_id,))
            receipt_row = cursor.fetchone() or {}
            with_receipts = int(receipt_row.get('with_receipt') or 0)
            missing_receipts = int(receipt_row.get('missing_receipt') or 0)
            pending_receipt_total = with_receipts + missing_receipts
            receipt_quality_percent = 100.0 if pending_receipt_total == 0 else round((with_receipts / pending_receipt_total) * 100.0, 2)

            dashboard_extras['employee'] = {
                'eta_requests': eta_requests,
                'monthly_allowance': monthly_allowance,
                'month_spend': month_spend,
                'allowance_used_percent': round(min((month_spend / monthly_allowance * 100.0) if monthly_allowance else 0.0, 100.0), 2),
                'category_spend': category_spend,
                'draft_reminders': missing_receipts,
                'compliance_score': compliance_score,
                'approved_count': approved_count,
                'rejected_count': rejected_count,
                'receipt_quality_percent': receipt_quality_percent,
                'missing_receipts': missing_receipts,
                'with_receipts': with_receipts,
            }

            status_counts = {'Pending': 0, 'Approved': 0, 'Rejected': 0}
            for stat in stats:
                status_key = (stat.get('status') or '').lower()
                if status_key in ['pending', 'approved', 'rejected']:
                    status_counts[status_key.title()] = int(stat.get('total_expenses') or 0)

            role_chart_data['employee'] = {
                'status_labels': list(status_counts.keys()),
                'status_values': list(status_counts.values()),
                'category_labels': [row.get('category') or 'Unspecified' for row in category_spend],
                'category_values': [round(float(row.get('total') or 0.0), 2) for row in category_spend],
                'receipt_labels': ['With Receipt', 'Missing Receipt'],
                'receipt_values': [with_receipts, missing_receipts],
            }

            pending_total = 0
            for stat in stats:
                if (stat.get('status') or '').lower() == 'pending':
                    pending_total = int(stat.get('total_expenses') or 0)
            if pending_total > 0:
                add_action_item('Track reimbursement ETA', f'{pending_total} request(s) currently awaiting review.', 'warning', 'view_expenses')
            if missing_receipts > 0:
                add_action_item('Attach missing receipts', f'{missing_receipts} pending request(s) are missing receipts.', 'danger', 'view_expenses')
            if month_spend >= (monthly_allowance * 0.8):
                add_action_item('Spending near monthly allowance', 'You have used at least 80% of your monthly budget cap.', 'warning', 'new_expense')

        # Line manager options
        elif role == 'line_manager':
            cursor.execute("""
                SELECT COALESCE(budget, 0) as budget
                FROM departments
                WHERE department_name = %s
                LIMIT 1
            """, (department_scope,))
            department_budget = float((cursor.fetchone() or {}).get('budget') or 0.0)

            cursor.execute("""
                SELECT COALESCE(SUM(e.amount), 0) as total
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE COALESCE(e.department, u.department) = %s
                  AND DATE_FORMAT(e.expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
            """, (department_scope,))
            month_spend = float((cursor.fetchone() or {}).get('total') or 0.0)

            cursor.execute("""
                SELECT COALESCE(SUM(e.amount), 0) as total
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE COALESCE(e.department, u.department) = %s
                  AND DATE_FORMAT(e.expense_date, '%%Y-%%m') = DATE_FORMAT(DATE_SUB(CURDATE(), INTERVAL 1 MONTH), '%%Y-%%m')
            """, (department_scope,))
            last_month_spend = float((cursor.fetchone() or {}).get('total') or 0.0)

            cursor.execute("""
                SELECT u.username,
                       COUNT(*) as pending_count,
                       AVG(DATEDIFF(CURDATE(), e.expense_date)) as avg_days
                FROM expenses e
                JOIN users u ON u.id = e.user_id
                WHERE e.status = 'pending'
                  AND COALESCE(e.department, u.department) = %s
                GROUP BY u.username
                ORDER BY avg_days DESC
                LIMIT 5
            """, (department_scope,))
            employee_aging = [
                {
                    'employee': row.get('username') or 'Unknown',
                    'pending_count': int(row.get('pending_count') or 0),
                    'avg_days': round(float(row.get('avg_days') or 0.0), 1),
                }
                for row in cursor.fetchall()
            ]

            cursor.execute("""
                SELECT COALESCE(p.project_name, 'Unassigned') as project_name,
                       COUNT(*) as pending_count,
                       AVG(DATEDIFF(CURDATE(), e.expense_date)) as avg_days
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                LEFT JOIN projects p ON p.id = e.project_id
                WHERE e.status = 'pending'
                  AND COALESCE(e.department, u.department) = %s
                GROUP BY COALESCE(p.project_name, 'Unassigned')
                ORDER BY avg_days DESC
                LIMIT 5
            """, (department_scope,))
            project_aging = [
                {
                    'project': row.get('project_name') or 'Unassigned',
                    'pending_count': int(row.get('pending_count') or 0),
                    'avg_days': round(float(row.get('avg_days') or 0.0), 1),
                }
                for row in cursor.fetchall()
            ]

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE e.status = 'pending'
                  AND COALESCE(e.department, u.department) = %s
                  AND e.amount < %s
            """, (department_scope, FINANCE_APPROVAL_THRESHOLD))
            low_risk_pending_count = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COALESCE(NULLIF(TRIM(e.comments), ''), 'No reason provided') as reason,
                       COUNT(*) as total
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                WHERE e.status = 'rejected'
                  AND COALESCE(e.department, u.department) = %s
                GROUP BY reason
                ORDER BY total DESC
                LIMIT 5
            """, (department_scope,))
            repeat_reasons = [
                {'reason': row.get('reason') or 'No reason provided', 'total': int(row.get('total') or 0)}
                for row in cursor.fetchall()
            ]

            delegate_to = session.get('delegate_reviewer') or ''
            delegate_until = session.get('delegate_until') or ''
            delegation_active = False
            if delegate_to and delegate_until:
                try:
                    delegation_active = datetime.strptime(delegate_until, '%Y-%m-%d').date() >= datetime.now().date()
                except ValueError:
                    delegation_active = False

            dashboard_extras['line_manager'] = {
                'department_budget': department_budget,
                'month_spend': month_spend,
                'last_month_spend': last_month_spend,
                'budget_variance': department_budget - month_spend,
                'employee_aging': employee_aging,
                'project_aging': project_aging,
                'delegation': {
                    'active': delegation_active,
                    'delegate_to': delegate_to,
                    'delegate_until': delegate_until,
                },
                'low_risk_pending_count': low_risk_pending_count,
                'repeat_reasons': repeat_reasons,
            }

            role_chart_data['line_manager'] = {
                'spend_labels': ['Budget', 'This Month', 'Last Month'],
                'spend_values': [round(department_budget, 2), round(month_spend, 2), round(last_month_spend, 2)],
                'employee_labels': [row.get('employee') or 'Unknown' for row in employee_aging],
                'employee_days': [float(row.get('avg_days') or 0.0) for row in employee_aging],
                'project_labels': [row.get('project') or 'Unassigned' for row in project_aging],
                'project_days': [float(row.get('avg_days') or 0.0) for row in project_aging],
            }

            aging_breach_total = sum(1 for item in employee_aging if item['avg_days'] > 5)
            if aging_breach_total:
                add_action_item('Review aged queue items', f'{aging_breach_total} team queue segment(s) are above 5 days.', 'danger', 'view_expenses')
            if low_risk_pending_count:
                add_action_item('Use batch review', f'{low_risk_pending_count} low-risk requests are ready for quick decision.', 'info', 'dashboard')
            if delegation_active:
                add_action_item('Delegation mode active', f'Review authority delegated to {delegate_to} until {delegate_until}.', 'info', 'dashboard')

        # Finance manager options
        elif role == 'finance_manager':
            pending_pipeline = float((stats[0] if stats else {}).get('pending_amount') or 0.0)

            cursor.execute("""
                SELECT COALESCE(SUM(amount), 0) as approved_month
                FROM expenses
                WHERE status = 'approved'
                  AND DATE_FORMAT(expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
            """)
            approved_month = float((cursor.fetchone() or {}).get('approved_month') or 0.0)

            cursor.execute("""
                SELECT COALESCE(SUM(amount), 0) as trailing_approved
                FROM expenses
                WHERE status = 'approved'
                  AND expense_date >= DATE_SUB(CURDATE(), INTERVAL 90 DAY)
            """)
            trailing_approved = float((cursor.fetchone() or {}).get('trailing_approved') or 0.0)
            forecast_30_days = round((trailing_approved / 90.0 * 30.0) + pending_pipeline, 2)

            cursor.execute("""
                SELECT title, amount, expense_date, COUNT(*) as duplicates
                FROM expenses
                GROUP BY title, amount, expense_date
                HAVING COUNT(*) > 1
                ORDER BY duplicates DESC, expense_date DESC
                LIMIT 6
            """)
            duplicate_claims = [
                {
                    'title': row.get('title') or 'Untitled',
                    'amount': float(row.get('amount') or 0.0),
                    'expense_date': row.get('expense_date'),
                    'duplicates': int(row.get('duplicates') or 0),
                }
                for row in cursor.fetchall()
            ]

            vat_categories = ['Travel', 'Technology', 'Office Supplies', 'Accommodation']
            placeholders = ', '.join(['%s'] * len(vat_categories))
            cursor.execute(f"""
                SELECT COUNT(*) as vat_count,
                       COALESCE(SUM(amount), 0) as vat_total
                FROM expenses
                WHERE category IN ({placeholders})
                  AND DATE_FORMAT(expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
            """, vat_categories)
            vat_row = cursor.fetchone() or {}

            cursor.execute("""
                SELECT COUNT(*) as high_value_pending
                FROM expenses
                WHERE status = 'pending' AND amount >= %s
            """, (FINANCE_APPROVAL_THRESHOLD,))
            high_value_pending = int((cursor.fetchone() or {}).get('high_value_pending') or 0)

            cursor.execute("""
                SELECT COALESCE(d.department_name, COALESCE(e.department, u.department), 'Unassigned') as department,
                       COALESCE(d.budget, 0) as budget,
                       COALESCE(SUM(e.amount), 0) as spend
                FROM expenses e
                LEFT JOIN users u ON u.id = e.user_id
                LEFT JOIN departments d ON d.department_name = COALESCE(e.department, u.department)
                WHERE DATE_FORMAT(e.expense_date, '%%Y-%%m') = DATE_FORMAT(CURDATE(), '%%Y-%%m')
                GROUP BY department, budget
                ORDER BY spend DESC
                LIMIT 6
            """)
            variance_rows = []
            for row in cursor.fetchall():
                budget_value = float(row.get('budget') or 0.0)
                spend_value = float(row.get('spend') or 0.0)
                variance_rows.append({
                    'department': row.get('department') or 'Unassigned',
                    'budget': budget_value,
                    'spend': spend_value,
                    'variance': budget_value - spend_value,
                })

            pending_count = int((stats[0] if stats else {}).get('pending_count') or 0)
            month_close_checklist = [
                {'label': 'Pending queue below 10 requests', 'done': pending_count < 10},
                {'label': 'No duplicate-claim clusters pending review', 'done': len(duplicate_claims) == 0},
                {'label': 'No high-value backlog above threshold', 'done': high_value_pending == 0},
                {'label': 'Approved spend updated this month', 'done': approved_month > 0},
            ]

            dashboard_extras['finance_manager'] = {
                'pending_pipeline': pending_pipeline,
                'approved_month': approved_month,
                'forecast_30_days': forecast_30_days,
                'duplicate_claims': duplicate_claims,
                'vat_eligible_total': float(vat_row.get('vat_total') or 0.0),
                'vat_eligible_count': int(vat_row.get('vat_count') or 0),
                'month_close_checklist': month_close_checklist,
                'cost_center_variance': variance_rows,
            }

            role_chart_data['finance_manager'] = {
                'pipeline_labels': ['Pending Pipeline', 'Approved This Month', 'Forecast 30 Days'],
                'pipeline_values': [round(pending_pipeline, 2), round(approved_month, 2), round(forecast_30_days, 2)],
                'risk_labels': ['Pending Total', 'Escalated'],
                'risk_values': [pending_count, int((stats[0] if stats else {}).get('escalated_count') or 0)],
                'variance_labels': [row.get('department') or 'Unassigned' for row in variance_rows],
                'variance_budget': [round(float(row.get('budget') or 0.0), 2) for row in variance_rows],
                'variance_spend': [round(float(row.get('spend') or 0.0), 2) for row in variance_rows],
            }

            if pending_count > 0:
                add_action_item('Complete month-end queue', f'{pending_count} request(s) are still awaiting finance review.', 'warning', 'view_expenses')
            if duplicate_claims:
                add_action_item('Duplicate risk detected', f'{len(duplicate_claims)} possible duplicate cluster(s) identified.', 'danger', 'view_expenses')

        # Audit officer options
        elif role == 'audit_officer':
            cursor.execute("""
                SELECT COALESCE(location, 'Unknown') as location,
                       HOUR(timestamp) as hour_slot,
                       COUNT(*) as total
                FROM audit_logs
                WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 7 DAY)
                GROUP BY COALESCE(location, 'Unknown'), HOUR(timestamp)
                ORDER BY total DESC
                LIMIT 12
            """)
            activity_heatmap = [
                {
                    'location': row.get('location') or 'Unknown',
                    'hour': int(row.get('hour_slot') or 0),
                    'total': int(row.get('total') or 0),
                }
                for row in cursor.fetchall()
            ]

            attendance_ready = ensure_audit_attendance_schema()
            suspicious_placeholders = ', '.join(['%s'] * len(SUSPICIOUS_AUDIT_ACTIONS))
            if attendance_ready:
                cursor.execute(f"""
                    SELECT
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) <= 24 THEN 1 ELSE 0 END) as under_24h,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) BETWEEN 25 AND 72 THEN 1 ELSE 0 END) as between_24h_72h,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, al.timestamp, NOW()) > 72 THEN 1 ELSE 0 END) as over_72h
                    FROM audit_logs al
                    LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
                    WHERE al.action IN ({suspicious_placeholders})
                      AND aae.audit_log_id IS NULL
                """, SUSPICIOUS_AUDIT_ACTIONS)
            else:
                cursor.execute(f"""
                    SELECT
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) <= 24 THEN 1 ELSE 0 END) as under_24h,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) BETWEEN 25 AND 72 THEN 1 ELSE 0 END) as between_24h_72h,
                        SUM(CASE WHEN TIMESTAMPDIFF(HOUR, timestamp, NOW()) > 72 THEN 1 ELSE 0 END) as over_72h
                    FROM audit_logs
                    WHERE action IN ({suspicious_placeholders})
                """, SUSPICIOUS_AUDIT_ACTIONS)
            unattended_buckets = cursor.fetchone() or {}

            cursor.execute("""
                SELECT COALESCE(username, 'unknown') as username,
                       SUM(CASE WHEN action = 'LOGIN_FAILED' THEN 1 ELSE 0 END) as failed_logins,
                       SUM(CASE WHEN action IN ('LOGIN_BLOCKED', 'CREATE_ERROR', 'DELETE_USER', 'DEACTIVATE_USER') THEN 1 ELSE 0 END) as risky_actions
                FROM audit_logs
                WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                GROUP BY COALESCE(username, 'unknown')
                ORDER BY risky_actions DESC, failed_logins DESC
                LIMIT 8
            """)
            risk_scorecard = []
            for row in cursor.fetchall():
                failed_logins = int(row.get('failed_logins') or 0)
                risky_actions = int(row.get('risky_actions') or 0)
                risk_scorecard.append({
                    'username': row.get('username') or 'unknown',
                    'failed_logins': failed_logins,
                    'risky_actions': risky_actions,
                    'score': (failed_logins * 2) + (risky_actions * 3),
                })

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_NAME = 'audit_logs_archive'
            """)
            archive_table_ready = int((cursor.fetchone() or {}).get('total') or 0) > 0
            archived_rows = 0
            if archive_table_ready:
                cursor.execute("SELECT COUNT(*) as total FROM audit_logs_archive")
                archived_rows = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("SELECT COUNT(*) as total FROM audit_logs WHERE timestamp < DATE_SUB(NOW(), INTERVAL %s DAY)", (AUDIT_LOG_RETENTION_DAYS,))
            active_old_logs = int((cursor.fetchone() or {}).get('total') or 0)

            audit_log_file = os.environ.get('AUDIT_LOG_FILE', os.path.join(app.root_path, 'audit.log'))
            log_file_exists = os.path.exists(audit_log_file)
            rotation_backups = len(glob.glob(f"{audit_log_file}.*"))

            cursor.execute(f"""
                SELECT resource, COUNT(*) as total
                FROM audit_logs
                WHERE action IN ({suspicious_placeholders})
                  AND timestamp >= DATE_SUB(NOW(), INTERVAL 30 DAY)
                GROUP BY resource
                ORDER BY total DESC
                LIMIT 8
            """, SUSPICIOUS_AUDIT_ACTIONS)
            top_risky_entities = [
                {'resource': row.get('resource') or 'unknown', 'total': int(row.get('total') or 0)}
                for row in cursor.fetchall()
            ]

            dashboard_extras['audit_officer'] = {
                'activity_heatmap': activity_heatmap,
                'unattended_buckets': {
                    'under_24h': int(unattended_buckets.get('under_24h') or 0),
                    'between_24h_72h': int(unattended_buckets.get('between_24h_72h') or 0),
                    'over_72h': int(unattended_buckets.get('over_72h') or 0),
                },
                'risk_scorecard': risk_scorecard,
                'integrity_monitor': {
                    'archive_table_ready': archive_table_ready,
                    'archived_rows': archived_rows,
                    'active_old_logs': active_old_logs,
                    'log_file_exists': log_file_exists,
                    'rotation_backups': rotation_backups,
                },
                'top_risky_entities': top_risky_entities,
            }

            role_chart_data['audit_officer'] = {
                'unattended_labels': ['<=24h', '25-72h', '>72h'],
                'unattended_values': [
                    int(unattended_buckets.get('under_24h') or 0),
                    int(unattended_buckets.get('between_24h_72h') or 0),
                    int(unattended_buckets.get('over_72h') or 0),
                ],
                'risk_labels': [row.get('username') or 'unknown' for row in risk_scorecard[:6]],
                'risk_values': [int(row.get('score') or 0) for row in risk_scorecard[:6]],
                'entity_labels': [row.get('resource') or 'unknown' for row in top_risky_entities[:6]],
                'entity_values': [int(row.get('total') or 0) for row in top_risky_entities[:6]],
            }

            if int(unattended_buckets.get('over_72h') or 0) > 0:
                add_action_item('Escalate unattended suspicious events', f"{int(unattended_buckets.get('over_72h') or 0)} alert(s) exceeded 72 hours.", 'danger', 'view_audit_logs')
            if active_old_logs > 0:
                add_action_item('Retention backlog requires archival', f'{active_old_logs} legacy log record(s) are beyond retention.', 'warning', 'view_audit_logs')

        # Administrator options
        elif role == 'administrator':
            cursor.execute("SELECT COUNT(*) as total FROM users")
            total_users = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM users
                WHERE role IN ('administrator', 'audit_officer', 'line_manager', 'finance_manager')
            """)
            privileged_users = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM users
                WHERE role IN ('administrator', 'audit_officer', 'line_manager', 'finance_manager')
                  AND (is_active = FALSE OR status = 'inactive')
            """)
            inactive_privileged = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM users
                WHERE role IN ('administrator', 'audit_officer', 'line_manager', 'finance_manager')
                  AND (last_login IS NULL OR last_login < DATE_SUB(NOW(), INTERVAL 45 DAY))
            """)
            stale_privileged = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM login_attempts
                WHERE success = FALSE
                  AND attempt_time >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
            """)
            failed_attempts_24h = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM audit_logs
                WHERE action = 'LOGIN_BLOCKED'
                  AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
            """)
            blocked_logins_24h = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM audit_logs
                WHERE action = 'CSRF_INVALID'
                  AND timestamp >= DATE_SUB(NOW(), INTERVAL 24 HOUR)
            """)
            csrf_invalid_24h = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM user_sessions
                WHERE terminated_at IS NULL
                  AND expires_at > NOW()
            """)
            live_sessions = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM information_schema.TABLES
                WHERE TABLE_SCHEMA = DATABASE()
                  AND TABLE_NAME = 'audit_logs_archive'
            """)
            archive_table_ready = int((cursor.fetchone() or {}).get('total') or 0) > 0
            archived_rows = 0
            if archive_table_ready:
                cursor.execute("SELECT COUNT(*) as total FROM audit_logs_archive")
                archived_rows = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("SELECT COUNT(*) as total FROM audit_logs WHERE timestamp < DATE_SUB(NOW(), INTERVAL %s DAY)", (AUDIT_LOG_RETENTION_DAYS,))
            active_old_logs = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as consent_total,
                       SUM(CASE WHEN given = TRUE THEN 1 ELSE 0 END) as consent_granted
                FROM consent_logs
            """)
            consent_row = cursor.fetchone() or {}

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM consent_logs
                WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 30 DAY)
            """)
            consent_30d = int((cursor.fetchone() or {}).get('total') or 0)

            cursor.execute("""
                SELECT COUNT(*) as total
                FROM data_access_logs
                WHERE timestamp >= DATE_SUB(NOW(), INTERVAL 30 DAY)
            """)
            data_access_30d = int((cursor.fetchone() or {}).get('total') or 0)

            expected_settings = {
                'session_timeout_minutes': str(DEFAULT_SESSION_TIMEOUT_MINUTES),
                'max_login_attempts': str(MAX_LOGIN_ATTEMPTS),
                'finance_approval_threshold': str(int(FINANCE_APPROVAL_THRESHOLD) if FINANCE_APPROVAL_THRESHOLD.is_integer() else FINANCE_APPROVAL_THRESHOLD),
                'audit_log_retention_days': str(AUDIT_LOG_RETENTION_DAYS),
            }
            setting_placeholders = ', '.join(['%s'] * len(expected_settings))
            cursor.execute(f"""
                SELECT setting_key, setting_value
                FROM security_settings
                WHERE setting_key IN ({setting_placeholders})
            """, tuple(expected_settings.keys()))
            setting_rows = cursor.fetchall()
            current_settings = {row.get('setting_key'): str(row.get('setting_value') or '') for row in setting_rows}

            config_drift_alerts = []
            for setting_key, expected_value in expected_settings.items():
                current_value = current_settings.get(setting_key)
                if current_value is None:
                    config_drift_alerts.append(f'Missing setting: {setting_key}')
                elif current_value != expected_value:
                    config_drift_alerts.append(f"{setting_key} differs (current: {current_value}, expected: {expected_value})")

            dashboard_extras['administrator'] = {
                'access_governance': {
                    'total_users': total_users,
                    'privileged_users': privileged_users,
                    'inactive_privileged': inactive_privileged,
                    'stale_privileged': stale_privileged,
                },
                'security_posture': {
                    'failed_attempts_24h': failed_attempts_24h,
                    'blocked_logins_24h': blocked_logins_24h,
                    'csrf_invalid_24h': csrf_invalid_24h,
                    'live_sessions': live_sessions,
                },
                'retention_monitor': {
                    'archived_rows': archived_rows,
                    'active_old_logs': active_old_logs,
                    'last_retention_run': LAST_RETENTION_JOB_RUN_AT.strftime('%Y-%m-%d %H:%M') if LAST_RETENTION_JOB_RUN_AT else 'Not yet executed',
                },
                'privacy_monitor': {
                    'consent_total': int(consent_row.get('consent_total') or 0),
                    'consent_granted': int(consent_row.get('consent_granted') or 0),
                    'consent_30d': consent_30d,
                    'data_access_30d': data_access_30d,
                },
                'config_drift_alerts': config_drift_alerts,
            }

            if inactive_privileged > 0:
                add_action_item('Review inactive privileged accounts', f'{inactive_privileged} privileged account(s) are inactive.', 'danger', 'manage_users')
            if blocked_logins_24h > 0:
                add_action_item('Investigate blocked login activity', f'{blocked_logins_24h} blocked login event(s) detected in 24h.', 'warning', 'view_audit_logs')
            if config_drift_alerts:
                add_action_item('Resolve security setting drift', f'{len(config_drift_alerts)} setting mismatch alert(s) detected.', 'warning', 'configure_system_settings')

        if not dashboard_extras['global']['action_center']:
            add_action_item('No urgent actions', 'All monitored dashboard workflows are currently within expected limits.', 'success', 'dashboard')

    except Exception as extras_exc:
        audit_logger.warning(f"Dashboard extras calculation warning: {extras_exc}")
    
    audit_log('VIEW', 'dashboard', f'Accessed dashboard as {role}')
    cursor.close()
    
    return render_template(
        'dashboard.html',
        stats=stats,
        role=role,
        admin_data=admin_data,
        dashboard_extras=dashboard_extras,
        role_chart_data=role_chart_data,
    )


@app.route('/dashboard/delegation', methods=['POST'])
@login_required
@role_required('line_manager')
def update_dashboard_delegation():
    """Allow line managers to define a temporary review delegate window."""
    delegate_to = sanitize_input(request.form.get('delegate_to') or '')
    delegate_until = sanitize_input(request.form.get('delegate_until') or '')

    if not delegate_to or not delegate_until:
        session.pop('delegate_reviewer', None)
        session.pop('delegate_until', None)
        audit_log('UPDATE', 'delegation', 'Cleared delegation mode for line manager dashboard')
        flash('Delegation mode cleared.', 'info')
        return redirect(url_for('dashboard'))

    try:
        until_date = datetime.strptime(delegate_until, '%Y-%m-%d').date()
    except ValueError:
        flash('Delegation end date is invalid.', 'danger')
        return redirect(url_for('dashboard'))

    if until_date < datetime.now().date():
        flash('Delegation end date cannot be in the past.', 'danger')
        return redirect(url_for('dashboard'))

    session['delegate_reviewer'] = delegate_to
    session['delegate_until'] = delegate_until
    audit_log('UPDATE', 'delegation', f'Delegated review role to {delegate_to} until {delegate_until}')
    flash('Delegation mode updated successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/expenses/batch-review', methods=['POST'])
@login_required
@role_required('line_manager', 'finance_manager')
def batch_review_expenses():
    """Batch review low-risk pending requests from dashboard controls."""
    reviewer_role = normalize_role(session.get('role'))
    decision = (request.form.get('decision') or '').strip().lower()
    comments = sanitize_input(request.form.get('comments') or '')
    max_items_raw = (request.form.get('max_items') or '10').strip()

    if decision not in ['approve', 'reject']:
        flash('Invalid batch review action selected.', 'danger')
        return redirect(url_for('dashboard'))

    try:
        max_items = int(max_items_raw)
    except ValueError:
        max_items = 10
    max_items = max(1, min(max_items, 50))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    if reviewer_role == 'line_manager':
        cursor.execute("""
            SELECT e.id
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            WHERE e.status = 'pending'
              AND COALESCE(e.department, u.department) = %s
              AND e.amount < %s
            ORDER BY e.created_at ASC
            LIMIT %s
        """, (session.get('department'), FINANCE_APPROVAL_THRESHOLD, max_items))
    else:
        cursor.execute("""
            SELECT id
            FROM expenses
            WHERE status = 'pending'
              AND amount < %s
            ORDER BY created_at ASC
            LIMIT %s
        """, (FINANCE_APPROVAL_THRESHOLD, max_items))

    pending_ids = [int(row.get('id') or 0) for row in cursor.fetchall() if int(row.get('id') or 0) > 0]
    if not pending_ids:
        cursor.close()
        flash('No eligible low-risk requests found for batch review.', 'info')
        return redirect(url_for('dashboard'))

    placeholders = ', '.join(['%s'] * len(pending_ids))
    new_status = 'approved' if decision == 'approve' else 'rejected'
    batch_note_prefix = 'Batch approved by dashboard action.' if decision == 'approve' else 'Batch rejected by dashboard action.'
    merged_comments = f"{batch_note_prefix} {comments}".strip()

    cursor.execute(f"""
        UPDATE expenses
        SET status = %s,
            approved_by = %s,
            approval_date = %s,
            comments = %s
        WHERE id IN ({placeholders})
    """, (new_status, session.get('id'), datetime.now(), merged_comments, *pending_ids))
    get_db_connection().commit()
    updated_total = cursor.rowcount
    cursor.close()

    action = 'BATCH_APPROVE' if decision == 'approve' else 'BATCH_REJECT'
    audit_log(action, 'expense', f'Batch processed {updated_total} low-risk requests')
    flash(f'Batch {decision} completed for {updated_total} request(s).', 'success')
    return redirect(url_for('dashboard'))


@app.route('/messages', methods=['GET'])
@login_required
def messages_center():
    """Shared collaboration center for direct chat, group chat, and targeted announcements."""
    if not ensure_messaging_schema():
        flash('Messaging is temporarily unavailable. Please try again shortly.', 'warning')
        return redirect(url_for('dashboard'))

    user_id = int(session.get('id') or 0)
    active_tab = (request.args.get('tab') or 'chat').strip().lower()
    if active_tab not in ['chat', 'announcement']:
        active_tab = 'chat'

    requested_room_id = request.args.get('room', type=int)

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    unread_selected_message_ids = set()

    cursor.execute(
        """
        SELECT r.id,
               r.room_name,
               r.room_type,
               COALESCE(MAX(m.created_at), r.created_at) as last_activity,
               (
                   SELECT COUNT(*)
                   FROM communication_chat_room_members rm2
                   WHERE rm2.room_id = r.id
               ) as member_count,
               SUBSTRING_INDEX(
                   GROUP_CONCAT(
                       CASE
                           WHEN m.id IS NULL THEN NULL
                           WHEN TRIM(COALESCE(m.message, '')) <> '' THEN REPLACE(m.message, '\n', ' ')
                           WHEN COALESCE(m.attachment_name, '') <> '' THEN CONCAT('[Attachment] ', m.attachment_name)
                           ELSE '[Message]'
                       END
                       ORDER BY m.created_at DESC, m.id DESC
                       SEPARATOR '\n'
                   ),
                   '\n',
                   1
               ) as last_message_preview
        FROM communication_chat_rooms r
        INNER JOIN communication_chat_room_members rm ON rm.room_id = r.id AND rm.user_id = %s
        LEFT JOIN communication_messages m ON m.room_id = r.id AND m.channel = 'chat'
        GROUP BY r.id, r.room_name, r.room_type, r.created_at
        ORDER BY last_activity DESC
        """,
        (user_id,),
    )
    chat_rooms = list(cursor.fetchall())

    selected_room = None
    if requested_room_id:
        selected_room = next((room for room in chat_rooms if int(room.get('id') or 0) == requested_room_id), None)

    if not selected_room and chat_rooms:
        selected_room = next((room for room in chat_rooms if room.get('room_type') == 'global'), chat_rooms[0])

    if active_tab == 'chat' and selected_room:
        selected_room_id = int(selected_room.get('id') or 0)
        cursor.execute(
            """
            SELECT m.id
            FROM communication_messages m
            INNER JOIN communication_message_recipients mr
                    ON mr.message_id = m.id AND mr.user_id = %s
            LEFT JOIN communication_reads r
                   ON r.message_id = m.id AND r.user_id = %s
            WHERE m.channel = 'chat'
              AND m.room_id = %s
              AND m.sender_id <> %s
              AND r.id IS NULL
              AND (m.expires_at IS NULL OR m.expires_at > NOW())
            ORDER BY m.created_at ASC
            """,
            (user_id, user_id, selected_room_id, user_id),
        )
        unread_selected_message_ids = {
            int(row.get('id') or 0)
            for row in cursor.fetchall()
            if int(row.get('id') or 0) > 0
        }

        cursor.execute(
            """
            INSERT INTO communication_reads (message_id, user_id, read_at)
            SELECT m.id, %s, NOW()
            FROM communication_messages m
            INNER JOIN communication_message_recipients mr
                    ON mr.message_id = m.id AND mr.user_id = %s
            LEFT JOIN communication_reads r
                   ON r.message_id = m.id AND r.user_id = %s
            WHERE m.sender_id <> %s
              AND m.channel = 'chat'
              AND m.room_id = %s
              AND r.id IS NULL
              AND (m.expires_at IS NULL OR m.expires_at > NOW())
            """,
            (user_id, user_id, user_id, user_id, selected_room_id),
        )
    elif active_tab == 'announcement':
        cursor.execute(
            """
            INSERT INTO communication_reads (message_id, user_id, read_at)
            SELECT m.id, %s, NOW()
            FROM communication_messages m
            INNER JOIN communication_message_recipients mr
                    ON mr.message_id = m.id AND mr.user_id = %s
            LEFT JOIN communication_reads r
                   ON r.message_id = m.id AND r.user_id = %s
            WHERE m.sender_id <> %s
              AND m.channel = 'announcement'
              AND r.id IS NULL
              AND (m.expires_at IS NULL OR m.expires_at > NOW())
            """,
            (user_id, user_id, user_id, user_id),
        )

    cursor.execute(
        """
        SELECT m.room_id, COUNT(*) as unread_total
        FROM communication_messages m
        INNER JOIN communication_message_recipients mr
                ON mr.message_id = m.id AND mr.user_id = %s
        LEFT JOIN communication_reads r
               ON r.message_id = m.id AND r.user_id = %s
        WHERE m.channel = 'chat'
          AND m.sender_id <> %s
          AND r.id IS NULL
          AND m.room_id IS NOT NULL
                    AND (m.expires_at IS NULL OR m.expires_at > NOW())
        GROUP BY m.room_id
        """,
        (user_id, user_id, user_id),
    )
    unread_by_room = {
        int(row.get('room_id') or 0): int(row.get('unread_total') or 0)
        for row in cursor.fetchall()
        if int(row.get('room_id') or 0) > 0
    }

    for room in chat_rooms:
        room['unread_count'] = unread_by_room.get(int(room.get('id') or 0), 0)
        room['member_count'] = int(room.get('member_count') or 0)
        preview = (room.get('last_message_preview') or '').strip()
        if len(preview) > 78:
            preview = f"{preview[:75].rstrip()}..."
        room['last_message_preview'] = preview or 'No messages yet.'

    def room_last_activity_sort_value(room_item):
        raw_value = room_item.get('last_activity')
        if isinstance(raw_value, datetime):
            return raw_value
        if isinstance(raw_value, str):
            for pattern in ['%Y-%m-%d %H:%M:%S.%f', '%Y-%m-%d %H:%M:%S']:
                try:
                    return datetime.strptime(raw_value, pattern)
                except ValueError:
                    continue
        return datetime.min

    chat_rooms.sort(
        key=lambda room_item: (
            int(room_item.get('unread_count') or 0) > 0,
            int(room_item.get('unread_count') or 0),
            room_last_activity_sort_value(room_item),
        ),
        reverse=True,
    )

    chat_messages = []
    if selected_room:
        selected_room_id = int(selected_room.get('id') or 0)
        cursor.execute(
            """
            SELECT m.id,
                   m.message,
                     m.attachment_name,
                     m.attachment_path,
                     m.attachment_mime,
                     m.attachment_size,
                   m.created_at,
                   m.sender_id,
                   u.username,
                   u.surname,
                   u.role
            FROM communication_messages m
            INNER JOIN users u ON u.id = m.sender_id
            INNER JOIN communication_chat_room_members rm
                    ON rm.room_id = m.room_id AND rm.user_id = %s
            WHERE m.channel = 'chat'
              AND m.room_id = %s
            ORDER BY m.created_at ASC
            LIMIT 250
            """,
            (user_id, selected_room_id),
        )
        chat_messages = cursor.fetchall()
        for message in chat_messages:
            message_id = int(message.get('id') or 0)
            message['was_unread'] = message_id in unread_selected_message_ids

    cursor.execute(
        """
        SELECT m.id,
               m.channel,
               m.subject,
               m.message,
               m.created_at,
               m.expires_at,
               m.sender_id,
               COALESCE(m.audience_label, 'Public') as audience_label,
               u.username,
               u.surname,
               u.role
        FROM communication_messages m
        INNER JOIN communication_message_recipients mr
                ON mr.message_id = m.id AND mr.user_id = %s
        INNER JOIN users u ON u.id = m.sender_id
        WHERE m.channel = 'announcement'
          AND (m.expires_at IS NULL OR m.expires_at > NOW())
        ORDER BY m.created_at DESC
        LIMIT 120
        """,
        (user_id,),
    )
    announcement_messages = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, username, surname, role, department, branch
        FROM users
        WHERE is_active = TRUE
        ORDER BY username ASC
        """
    )
    available_users = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, project_name
        FROM projects
        WHERE status IN ('active', 'on_hold')
        ORDER BY project_name ASC
        """
    )
    available_projects = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, category_name
        FROM expense_categories
        WHERE status = 'active'
        ORDER BY category_name ASC
        """
    )
    available_categories = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, branch_name
        FROM branches
        WHERE status = 'active'
        ORDER BY branch_name ASC
        """
    )
    available_branches = cursor.fetchall()

    get_db_connection().commit()
    cursor.close()

    audit_log('VIEW', 'messages', 'Opened collaboration center')
    return render_template(
        'messages.html',
        active_tab=active_tab,
        chat_rooms=chat_rooms,
        selected_room=selected_room,
        chat_messages=chat_messages,
        announcement_messages=announcement_messages,
        available_users=available_users,
        available_projects=available_projects,
        available_categories=available_categories,
        available_branches=available_branches,
    )


@app.route('/messages/chat/rooms', methods=['POST'])
@login_required
def create_chat_room():
    """Create or resolve a direct/group chat room and open it."""
    if not ensure_messaging_schema():
        flash('Messaging is temporarily unavailable. Please try again shortly.', 'warning')
        return redirect(url_for('dashboard'))

    user_id = int(session.get('id') or 0)
    conversation_type = (request.form.get('conversation_type') or 'direct').strip().lower()
    if conversation_type not in ['global', 'direct', 'group']:
        conversation_type = 'direct'

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    room_id = None

    cursor.execute(
        """
        SELECT id
        FROM communication_chat_rooms
        WHERE room_type = 'global'
        ORDER BY id ASC
        LIMIT 1
        """
    )
    global_room = cursor.fetchone() or {}
    global_room_id = int(global_room.get('id') or 0)

    if conversation_type == 'global':
        room_id = global_room_id

    elif conversation_type == 'direct':
        direct_user_raw = (request.form.get('direct_user_id') or '').strip()
        if not direct_user_raw.isdigit():
            cursor.close()
            flash('Select a user for direct chat.', 'warning')
            return redirect(url_for('messages_center', tab='chat'))

        direct_user_id = int(direct_user_raw)
        if direct_user_id == user_id:
            cursor.close()
            flash('Select another user for direct chat.', 'warning')
            return redirect(url_for('messages_center', tab='chat'))

        cursor.execute(
            """
            SELECT id, username, surname
            FROM users
            WHERE id = %s AND is_active = TRUE
            """,
            (direct_user_id,),
        )
        direct_user = cursor.fetchone()
        if not direct_user:
            cursor.close()
            flash('The selected user is not available for chat.', 'warning')
            return redirect(url_for('messages_center', tab='chat'))

        cursor.execute(
            """
            SELECT r.id
            FROM communication_chat_rooms r
            INNER JOIN communication_chat_room_members rm ON rm.room_id = r.id
            WHERE r.room_type = 'direct'
            GROUP BY r.id
            HAVING COUNT(*) = 2
               AND SUM(CASE WHEN rm.user_id = %s THEN 1 ELSE 0 END) = 1
               AND SUM(CASE WHEN rm.user_id = %s THEN 1 ELSE 0 END) = 1
            LIMIT 1
            """,
            (user_id, direct_user_id),
        )
        existing_room = cursor.fetchone()
        if existing_room:
            room_id = int(existing_room.get('id') or 0)
        else:
            room_name = f"Direct: {session.get('username')} / {direct_user.get('username')}"
            cursor.execute(
                """
                INSERT INTO communication_chat_rooms (room_name, room_type, created_by)
                VALUES (%s, 'direct', %s)
                """,
                (room_name, user_id),
            )
            room_id = int(cursor.lastrowid or 0)
            cursor.executemany(
                """
                INSERT IGNORE INTO communication_chat_room_members (room_id, user_id, added_by)
                VALUES (%s, %s, %s)
                """,
                [
                    (room_id, user_id, user_id),
                    (room_id, direct_user_id, user_id),
                ],
            )

    else:
        selected_raw_ids = request.form.getlist('group_user_ids')
        selected_ids = sorted({int(item) for item in selected_raw_ids if str(item).isdigit() and int(item) != user_id})
        if not selected_ids:
            cursor.close()
            flash('Select one or more users for group chat.', 'warning')
            return redirect(url_for('messages_center', tab='chat'))

        placeholders = ', '.join(['%s'] * len(selected_ids))
        cursor.execute(
            f"""
            SELECT id
            FROM users
            WHERE is_active = TRUE
              AND id IN ({placeholders})
            """,
            tuple(selected_ids),
        )
        valid_ids = sorted({int(row.get('id') or 0) for row in cursor.fetchall() if int(row.get('id') or 0) > 0})
        if not valid_ids:
            cursor.close()
            flash('No valid users selected for group chat.', 'warning')
            return redirect(url_for('messages_center', tab='chat'))

        group_name = sanitize_input((request.form.get('group_name') or '').strip())
        if not group_name:
            group_name = f"Group Chat {datetime.now().strftime('%Y-%m-%d %H:%M')}"

        cursor.execute(
            """
            INSERT INTO communication_chat_rooms (room_name, room_type, created_by)
            VALUES (%s, 'group', %s)
            """,
            (group_name[:180], user_id),
        )
        room_id = int(cursor.lastrowid or 0)
        member_ids = [user_id, *valid_ids]
        cursor.executemany(
            """
            INSERT IGNORE INTO communication_chat_room_members (room_id, user_id, added_by)
            VALUES (%s, %s, %s)
            """,
            [(room_id, member_id, user_id) for member_id in member_ids],
        )

    get_db_connection().commit()
    cursor.close()

    if not room_id:
        flash('Unable to open the requested chat room.', 'danger')
        return redirect(url_for('messages_center', tab='chat'))

    audit_log('CREATE', 'chat_room', f'Opened {conversation_type} chat room {room_id}')
    return redirect(url_for('messages_center', tab='chat', room=room_id))


@app.route('/messages/chat', methods=['POST'])
@login_required
def post_chat_message():
    """Post a message to a selected chat room."""
    if not ensure_messaging_schema():
        flash('Messaging is temporarily unavailable. Please try again shortly.', 'warning')
        return redirect(url_for('dashboard'))

    user_id = int(session.get('id') or 0)
    message_text = sanitize_input((request.form.get('message') or '').strip())
    attachment = request.files.get('attachment')
    has_attachment = bool(attachment and getattr(attachment, 'filename', None))
    room_id_raw = (request.form.get('room_id') or '').strip()
    if not message_text and not has_attachment:
        flash('Provide a message or attach a file.', 'warning')
        return redirect(url_for('messages_center', tab='chat'))
    if len(message_text) > 1000:
        flash('Chat message is too long. Please keep it under 1000 characters.', 'warning')
        return redirect(url_for('messages_center', tab='chat'))
    if has_attachment:
        attachment_valid, attachment_error = validate_chat_attachment(attachment)
        if not attachment_valid:
            flash(attachment_error, 'warning')
            return redirect(url_for('messages_center', tab='chat'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

    if room_id_raw.isdigit():
        room_id = int(room_id_raw)
    else:
        cursor.execute(
            """
            SELECT id
            FROM communication_chat_rooms
            WHERE room_type = 'global'
            ORDER BY id ASC
            LIMIT 1
            """
        )
        room_row = cursor.fetchone() or {}
        room_id = int(room_row.get('id') or 0)

    cursor.execute(
        """
        SELECT r.id, r.room_type
        FROM communication_chat_rooms r
        INNER JOIN communication_chat_room_members rm ON rm.room_id = r.id
        WHERE r.id = %s
          AND rm.user_id = %s
        LIMIT 1
        """,
        (room_id, user_id),
    )
    room = cursor.fetchone()
    if not room:
        cursor.close()
        flash('You are not a member of the selected chat room.', 'warning')
        return redirect(url_for('messages_center', tab='chat'))

    room_type = (room.get('room_type') or 'group').strip().lower()
    recipient_type = 'public'
    if room_type == 'direct':
        recipient_type = 'direct'
    elif room_type == 'group':
        recipient_type = 'group'

    attachment_name = None
    attachment_path = None
    attachment_mime = None
    attachment_size = None
    if has_attachment:
        original_name = secure_filename(attachment.filename or '')
        if not original_name:
            cursor.close()
            flash('Attachment filename is invalid.', 'warning')
            return redirect(url_for('messages_center', tab='chat', room=room_id))

        attachment_name = original_name[:255]
        attachment_size = chat_attachment_file_size(attachment)
        attachment_mime = normalize_chat_attachment_mime(getattr(attachment, 'mimetype', ''))
        if not attachment_mime or attachment_mime == 'application/octet-stream':
            guessed_mime = normalize_chat_attachment_mime(mimetypes.guess_type(attachment_name)[0])
            attachment_mime = guessed_mime or 'application/octet-stream'
        attachment_mime = attachment_mime[:120]
        unique_name = f"{uuid4().hex}_{attachment_name}"
        save_path = os.path.join(CHAT_ATTACHMENT_UPLOAD_ABSOLUTE_DIR, unique_name)
        attachment.save(save_path)
        attachment_path = unique_name

    cursor.execute(
        """
        INSERT INTO communication_messages (
            sender_id,
            room_id,
            channel,
            message,
            audience_label,
            attachment_name,
            attachment_path,
            attachment_mime,
            attachment_size
        )
        VALUES (%s, %s, 'chat', %s, %s, %s, %s, %s, %s)
        """,
        (
            user_id,
            room_id,
            message_text or '',
            'Chat Room',
            attachment_name,
            attachment_path,
            attachment_mime,
            attachment_size,
        ),
    )
    message_id = int(cursor.lastrowid or 0)

    cursor.execute(
        """
        INSERT IGNORE INTO communication_message_recipients (message_id, user_id, recipient_type)
        SELECT %s, rm.user_id, %s
        FROM communication_chat_room_members rm
        WHERE rm.room_id = %s
        """,
        (message_id, recipient_type, room_id),
    )

    get_db_connection().commit()
    cursor.close()

    audit_log('CREATE', 'chat_message', 'Posted team chat message')
    flash('Chat update sent.', 'success')
    return redirect(url_for('messages_center', tab='chat', room=room_id))


@app.route('/messages/chat/attachments/<int:message_id>', methods=['GET'])
@login_required
def view_chat_attachment(message_id):
    """Serve chat attachments only to authorized chat recipients."""
    if not ensure_messaging_schema():
        return '', 503

    user_id = int(session.get('id') or 0)
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute(
        """
        SELECT m.id,
               m.attachment_name,
               m.attachment_path,
               m.attachment_mime
        FROM communication_messages m
        INNER JOIN communication_message_recipients mr
                ON mr.message_id = m.id AND mr.user_id = %s
        WHERE m.id = %s
          AND m.channel = 'chat'
          AND m.attachment_path IS NOT NULL
        LIMIT 1
        """,
        (user_id, message_id),
    )
    record = cursor.fetchone() or {}
    cursor.close()

    if not record:
        return '', 404

    attachment_file = resolve_chat_attachment_path(record.get('attachment_path'))
    if not attachment_file:
        return '', 404

    attachment_mime = (record.get('attachment_mime') or 'application/octet-stream').strip().lower()
    response = send_file(
        attachment_file,
        mimetype=attachment_mime,
        as_attachment=False,
        download_name=record.get('attachment_name') or os.path.basename(attachment_file),
    )
    response.headers['Content-Disposition'] = f'inline; filename="{record.get("attachment_name") or os.path.basename(attachment_file)}"'
    return response


@app.route('/messages/announcement', methods=['POST'])
@login_required
def post_announcement_message():
    """Post an announcement to public or targeted audiences."""
    if not ensure_messaging_schema():
        flash('Messaging is temporarily unavailable. Please try again shortly.', 'warning')
        return redirect(url_for('dashboard'))

    user_id = int(session.get('id') or 0)
    subject = sanitize_input((request.form.get('subject') or '').strip())
    message_text = sanitize_input((request.form.get('message') or '').strip())
    expires_on_raw = (request.form.get('expires_on') or '').strip()
    audience_type = (request.form.get('audience_type') or 'public').strip().lower()

    if not message_text:
        flash('Announcement message cannot be empty.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))
    if len(subject) > 160:
        flash('Announcement title is too long. Use 160 characters or less.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))
    if len(message_text) > 2000:
        flash('Announcement is too long. Please keep it under 2000 characters.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))

    expires_at = None
    if expires_on_raw:
        try:
            expires_day = datetime.strptime(expires_on_raw, '%Y-%m-%d')
        except ValueError:
            flash('Announcement expiry date is invalid.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        if expires_day.date() < datetime.now().date():
            flash('Announcement expiry date cannot be in the past.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        expires_at = expires_day + timedelta(days=1) - timedelta(seconds=1)

    if audience_type not in ['public', 'users', 'project', 'category', 'branch']:
        flash('Invalid announcement audience selected.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    target_user_ids = set()
    recipient_type = 'public'
    audience_label = 'Public'

    if audience_type == 'public':
        cursor.execute("SELECT id FROM users WHERE is_active = TRUE")
        target_user_ids.update(int(row.get('id') or 0) for row in cursor.fetchall() if int(row.get('id') or 0) > 0)

    elif audience_type == 'users':
        selected_user_ids = sorted({int(item) for item in request.form.getlist('target_user_ids') if str(item).isdigit()})
        if not selected_user_ids:
            cursor.close()
            flash('Select one or more target users.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        placeholders = ', '.join(['%s'] * len(selected_user_ids))
        cursor.execute(
            f"""
            SELECT id
            FROM users
            WHERE is_active = TRUE
              AND id IN ({placeholders})
            """,
            tuple(selected_user_ids),
        )
        target_user_ids.update(int(row.get('id') or 0) for row in cursor.fetchall() if int(row.get('id') or 0) > 0)
        recipient_type = 'direct'
        audience_label = f"Selected users ({len(target_user_ids)})"

    elif audience_type == 'project':
        project_id_raw = (request.form.get('project_id') or '').strip()
        if not project_id_raw.isdigit():
            cursor.close()
            flash('Select a project for targeting.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        project_id = int(project_id_raw)
        cursor.execute("SELECT project_name FROM projects WHERE id = %s", (project_id,))
        project_row = cursor.fetchone()
        if not project_row:
            cursor.close()
            flash('Selected project was not found.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        cursor.execute(
            """
            SELECT DISTINCT scoped.user_id
            FROM (
                SELECT manager_id as user_id FROM projects WHERE id = %s
                UNION
                SELECT created_by as user_id FROM projects WHERE id = %s
                UNION
                SELECT user_id FROM expenses WHERE project_id = %s
            ) scoped
            WHERE scoped.user_id IS NOT NULL
            """,
            (project_id, project_id, project_id),
        )
        target_user_ids.update(int(row.get('user_id') or 0) for row in cursor.fetchall() if int(row.get('user_id') or 0) > 0)
        recipient_type = 'project'
        audience_label = f"Project: {project_row.get('project_name')}"

    elif audience_type == 'category':
        category_id_raw = (request.form.get('category_id') or '').strip()
        if not category_id_raw.isdigit():
            cursor.close()
            flash('Select a category for targeting.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        category_id = int(category_id_raw)
        cursor.execute(
            """
            SELECT id, category_name, line_manager_id
            FROM expense_categories
            WHERE id = %s
            """,
            (category_id,),
        )
        category_row = cursor.fetchone()
        if not category_row:
            cursor.close()
            flash('Selected category was not found.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        category_name = category_row.get('category_name')
        cursor.execute(
            """
            SELECT DISTINCT scoped.user_id
            FROM (
                SELECT line_manager_id as user_id FROM expense_categories WHERE id = %s
                UNION
                SELECT user_id FROM expenses WHERE category = %s
                UNION
                SELECT manager_id as user_id FROM projects WHERE category_id = %s
                UNION
                SELECT created_by as user_id FROM projects WHERE category_id = %s
            ) scoped
            WHERE scoped.user_id IS NOT NULL
            """,
            (category_id, category_name, category_id, category_id),
        )
        target_user_ids.update(int(row.get('user_id') or 0) for row in cursor.fetchall() if int(row.get('user_id') or 0) > 0)
        recipient_type = 'category'
        audience_label = f"Category: {category_name}"

    elif audience_type == 'branch':
        branch_id_raw = (request.form.get('branch_id') or '').strip()
        if not branch_id_raw.isdigit():
            cursor.close()
            flash('Select a branch for targeting.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        branch_id = int(branch_id_raw)
        cursor.execute("SELECT branch_name FROM branches WHERE id = %s", (branch_id,))
        branch_row = cursor.fetchone()
        if not branch_row:
            cursor.close()
            flash('Selected branch was not found.', 'warning')
            return redirect(url_for('messages_center', tab='announcement'))

        branch_name = branch_row.get('branch_name')
        cursor.execute(
            """
            SELECT id
            FROM users
            WHERE is_active = TRUE
              AND branch = %s
            """,
            (branch_name,),
        )
        target_user_ids.update(int(row.get('id') or 0) for row in cursor.fetchall() if int(row.get('id') or 0) > 0)
        recipient_type = 'branch'
        audience_label = f"Branch: {branch_name}"

    target_user_ids.add(user_id)
    non_sender_targets = {target_id for target_id in target_user_ids if target_id != user_id}
    if audience_type != 'public' and not non_sender_targets:
        cursor.close()
        flash('No users matched the selected audience scope.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))

    if not target_user_ids:
        cursor.close()
        flash('No users matched the selected announcement audience.', 'warning')
        return redirect(url_for('messages_center', tab='announcement'))

    cursor.execute(
        """
        INSERT INTO communication_messages (sender_id, channel, subject, message, audience_label, expires_at)
        VALUES (%s, 'announcement', %s, %s, %s, %s)
        """,
        (user_id, subject or 'Announcement', message_text, audience_label, expires_at),
    )
    message_id = int(cursor.lastrowid or 0)

    cursor.executemany(
        """
        INSERT IGNORE INTO communication_message_recipients (message_id, user_id, recipient_type)
        VALUES (%s, %s, %s)
        """,
        [(message_id, target_user_id, recipient_type) for target_user_id in sorted(target_user_ids)],
    )

    get_db_connection().commit()
    cursor.close()

    audit_log('CREATE', 'announcement', f'Posted announcement to {audience_label} ({len(target_user_ids)} recipients)')
    flash('Announcement posted.', 'success')
    return redirect(url_for('messages_center', tab='announcement'))

# ============================================================================
# EXPENSE MANAGEMENT ROUTES
# ============================================================================

@app.route('/expenses', methods=['GET'])
@login_required
def view_expenses():
    """View expenses based on user role"""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    user_id = session.get('id')
    role = normalize_role(session.get('role'))
    
    if role == 'employee':
        cursor.execute("""
            SELECT e.*, COALESCE(e.department, u.department) as resolved_department,
                   u.username as submitted_by,
                   u.surname as submitted_surname,
                   p.project_name
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            LEFT JOIN projects p ON p.id = e.project_id
            WHERE e.user_id = %s
            ORDER BY e.created_at DESC
        """, (user_id,))
    elif role == 'line_manager':
        cursor.execute("""
            SELECT e.*, COALESCE(e.department, u.department) as resolved_department,
                   u.username as submitted_by,
                   u.surname as submitted_surname,
                   p.project_name
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            LEFT JOIN projects p ON p.id = e.project_id
            WHERE COALESCE(e.department, u.department) = %s
            ORDER BY e.created_at DESC
        """, (session.get('department'),))
    else:  # finance_manager / administrator / audit_officer
        cursor.execute("""
            SELECT e.*, COALESCE(e.department, u.department) as resolved_department,
                   u.username as submitted_by,
                   u.surname as submitted_surname,
                   p.project_name
            FROM expenses e
            LEFT JOIN users u ON u.id = e.user_id
            LEFT JOIN projects p ON p.id = e.project_id
            ORDER BY e.created_at DESC
        """)
    
    expenses = cursor.fetchall()
    for expense in expenses:
        if not expense.get('department'):
            expense['department'] = expense.get('resolved_department')
    cursor.close()
    
    audit_log('VIEW', 'expenses_list', f'Viewed expenses as {role}')
    return render_template('expenses.html', expenses=expenses, role=role)

@app.route('/expenses/new', methods=['GET', 'POST'])
@login_required
@role_required('employee')
def new_expense():
    """Create new expense submission"""
    msg = ''
    ensure_project_governance_schema()

    preload_cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    preload_cursor.execute(
        """
        SELECT id,
               category_name,
               COALESCE(requires_project, 1) as requires_project,
               line_manager_id,
               branch_id
        FROM expense_categories
        WHERE status = 'active'
        ORDER BY category_name ASC
        """
    )
    available_categories = preload_cursor.fetchall()

    preload_cursor.execute(
        """
        SELECT p.id,
               p.project_name,
               p.start_date,
               p.end_date,
               p.category_id,
               COALESCE(c.category_name, 'Unspecified') as category_name
        FROM projects p
        LEFT JOIN expense_categories c ON c.id = p.category_id
        WHERE p.status = 'active'
        ORDER BY p.project_name ASC
        """
    )
    available_projects = preload_cursor.fetchall()
    preload_cursor.close()

    if not available_categories:
        available_categories = [
            {
                'id': idx + 1,
                'category_name': row['name'],
                'requires_project': int(row['requires_project']),
                'line_manager_id': None,
                'branch_id': None,
            }
            for idx, row in enumerate(DEFAULT_EXPENSE_CATEGORIES)
        ]

    categories_by_id = {str(row.get('id')): row for row in available_categories}

    def parse_iso_date(raw_value):
        value = str(raw_value or '').strip()
        if not value:
            return None
        try:
            return datetime.strptime(value[:10], '%Y-%m-%d').date()
        except ValueError:
            return None

    if request.method == 'POST':
        title = sanitize_input(request.form.get('title'))
        description = sanitize_input(request.form.get('description'))
        amount = request.form.get('amount')
        category_id_raw = (request.form.get('category_id') or '').strip()
        legacy_category = sanitize_input(request.form.get('category') or '')
        expense_date = request.form.get('expense_date')
        project_id_raw = request.form.get('project_id', '').strip()
        employee_department = session.get('department')
        receipt = request.files.get('receipt')
        receipt_path = None
        receipt_filename = None
        receipt_size = None
        receipt_type = None
        saved_receipt_absolute_path = None

        selected_category = categories_by_id.get(category_id_raw)
        selected_category_name = ''
        requires_project = True
        if selected_category:
            selected_category_name = selected_category.get('category_name') or ''
            requires_project = bool(int(selected_category.get('requires_project') or 0))
        elif isinstance(legacy_category, str) and legacy_category.strip():
            selected_category_name = legacy_category.strip()
            requires_project = True
        
        # Validation
        try:
            amount_float = float(amount)
            receipt_valid, receipt_validation_message = validate_receipt_upload(receipt)
            if amount_float <= 0:
                msg = 'Amount must be greater than 0'
            elif not title or not description or not selected_category_name:
                msg = 'Please fill out all required fields'
            elif not expense_date:
                msg = 'Please provide the expense date.'
            elif requires_project and not available_projects:
                msg = 'No active projects are available for this category. Please contact your line manager.'
            elif requires_project and not project_id_raw.isdigit():
                msg = 'This category requires a valid project allocation.'
            elif not receipt_valid:
                msg = receipt_validation_message
            else:
                expense_date_value = parse_iso_date(expense_date)
                if not expense_date_value:
                    msg = 'Please provide a valid expense date.'

                project_id = int(project_id_raw) if project_id_raw.isdigit() else None
                selected_project = None

                if not msg and project_id is not None:
                    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
                    cursor.execute(
                        """
                        SELECT id,
                               project_name,
                               category_id,
                               start_date,
                               end_date
                        FROM projects
                        WHERE id = %s AND status = 'active'
                        LIMIT 1
                        """,
                        (project_id,),
                    )
                    selected_project = cursor.fetchone()
                    cursor.close()

                    if not selected_project:
                        msg = 'Selected project is no longer available.'
                    else:
                        project_category_id = int(selected_project.get('category_id') or 0)
                        selected_category_id = int(selected_category.get('id') or 0) if selected_category else 0
                        if selected_category_id and project_category_id and project_category_id != selected_category_id:
                            msg = 'Selected project does not belong to the chosen category.'

                        project_start = parse_iso_date(selected_project.get('start_date'))
                        project_end = parse_iso_date(selected_project.get('end_date'))
                        if project_start and expense_date_value and expense_date_value < project_start:
                            msg = 'Expense date is earlier than the project start date.'
                        elif project_end and expense_date_value and expense_date_value > project_end:
                            msg = 'Expense date is later than the project end date.'

                if not msg and requires_project and project_id is None:
                    msg = 'A project is required for this category.'

                if receipt and receipt.filename:
                    original_name = secure_filename(receipt.filename)
                    unique_name = f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{uuid4().hex[:8]}_{original_name}"
                    save_path = os.path.join(RECEIPT_UPLOAD_ABSOLUTE_DIR, unique_name)
                    receipt.save(save_path)
                    saved_receipt_absolute_path = save_path
                    receipt_path = unique_name
                    receipt_filename = original_name
                    receipt_size = os.path.getsize(save_path)
                    receipt_type = (receipt.mimetype or original_name.rsplit('.', 1)[-1]).lower()

                if msg:
                    if saved_receipt_absolute_path and os.path.exists(saved_receipt_absolute_path):
                        try:
                            os.remove(saved_receipt_absolute_path)
                        except OSError:
                            pass
                    return render_template(
                        'new_expense.html',
                        msg=msg,
                        projects=available_projects,
                        categories=available_categories,
                    )

                cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

                cursor.execute("""
                    INSERT INTO expenses 
                      (user_id, title, description, amount, category, expense_date, receipt_path, department, project_id, status, created_at)
                      VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """, (session.get('id'), title, description, amount_float, selected_category_name,
                        expense_date, receipt_path, employee_department, project_id, 'pending', datetime.now()))
                get_db_connection().commit()
                expense_id = cursor.lastrowid

                if receipt_path:
                    try:
                        cursor.execute("""
                            INSERT INTO receipts (expense_id, filename, file_path, file_size, file_type)
                            VALUES (%s, %s, %s, %s, %s)
                        """, (expense_id, receipt_filename or '', receipt_path, receipt_size, receipt_type))
                        get_db_connection().commit()
                    except Exception as receipt_exc:
                        audit_logger.warning(f"Failed to store receipt metadata for expense {expense_id}: {receipt_exc}")
                
                audit_log('CREATE', 'expense', f'Created expense {expense_id}: {title} - ${amount_float}')
                flash('Expense submitted successfully!', 'success')
                cursor.close()
                return redirect(url_for('view_expenses'))
        except ValueError:
            msg = 'Invalid amount format'
        except Exception as exc:
            msg = 'Unable to submit expense right now. Please try again.'
            audit_log('CREATE_ERROR', 'expense', f'Expense create error: {exc}')
            if saved_receipt_absolute_path and os.path.exists(saved_receipt_absolute_path):
                try:
                    os.remove(saved_receipt_absolute_path)
                except OSError:
                    pass
    
    return render_template(
        'new_expense.html',
        msg=msg,
        projects=available_projects,
        categories=available_categories,
    )

@app.route('/expenses/<int:expense_id>', methods=['GET'])
@login_required
def view_expense_detail(expense_id):
    """View expense details"""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("""
        SELECT e.*, COALESCE(e.department, u.department) as effective_department,
               p.project_name,
               u.username as submitter_name,
               u.surname as submitter_surname
        FROM expenses e
        LEFT JOIN users u ON u.id = e.user_id
        LEFT JOIN projects p ON p.id = e.project_id
        WHERE e.id = %s
    """, (expense_id,))
    expense = cursor.fetchone()
    
    if not expense:
        flash('Expense not found', 'danger')
        cursor.close()
        return redirect(url_for('view_expenses'))
    
    # Authorization check
    current_role = normalize_role(session.get('role'))
    expense['department'] = expense.get('department') or expense.get('effective_department')
    if current_role == 'employee' and expense['user_id'] != session.get('id'):
        audit_logger.warning(f"Unauthorized access attempt by {session.get('username')} to expense {expense_id}")
        flash('You do not have permission to view this expense', 'danger')
        cursor.close()
        return redirect(url_for('view_expenses'))

    if current_role == 'line_manager' and expense.get('effective_department') != session.get('department'):
        audit_logger.warning(f"Unauthorized cross-department access attempt by {session.get('username')} to expense {expense_id}")
        flash('You can only view requests from your department', 'danger')
        cursor.close()
        return redirect(url_for('view_expenses'))
    
    audit_log('VIEW', 'expense_detail', f'Viewed expense {expense_id}')
    cursor.close()
    
    return render_template('expense_detail.html', expense=expense)


@app.route('/expenses/<int:expense_id>/receipt', methods=['GET'])
@login_required
def view_expense_receipt(expense_id):
    """Serve receipt files through authorized access checks only."""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute(
        """
        SELECT e.id, e.user_id, e.receipt_path,
               COALESCE(e.department, u.department) as effective_department
        FROM expenses e
        LEFT JOIN users u ON u.id = e.user_id
        WHERE e.id = %s
        """,
        (expense_id,),
    )
    expense = cursor.fetchone()
    cursor.close()

    if not expense or not expense.get('receipt_path'):
        flash('Receipt not found for this expense.', 'warning')
        return redirect(url_for('view_expense_detail', expense_id=expense_id))

    current_role = normalize_role(session.get('role'))
    if current_role == 'employee' and expense.get('user_id') != session.get('id'):
        flash('You do not have permission to access this receipt.', 'danger')
        return redirect(url_for('view_expenses'))

    if current_role == 'line_manager' and expense.get('effective_department') != session.get('department'):
        flash('You can only access receipts from your department.', 'danger')
        return redirect(url_for('view_expenses'))

    receipt_file = resolve_receipt_path(expense.get('receipt_path'))
    if not receipt_file:
        flash('Receipt file is unavailable.', 'warning')
        return redirect(url_for('view_expense_detail', expense_id=expense_id))

    audit_log('VIEW', 'expense_receipt', f'Viewed receipt for expense {expense_id}')
    return send_file(receipt_file, as_attachment=False)

@app.route('/expenses/<int:expense_id>/approve', methods=['POST'])
@login_required
@role_required('line_manager', 'finance_manager')
def approve_expense(expense_id):
    """Approve expense based on workflow role."""
    return_to = (request.form.get('return_to') or '').strip()
    redirect_target = return_to if return_to.startswith('/dashboard') else url_for('view_expenses')

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("""
        SELECT e.*, COALESCE(e.department, u.department) as effective_department
        FROM expenses e
        LEFT JOIN users u ON u.id = e.user_id
        WHERE e.id = %s
    """, (expense_id,))
    expense = cursor.fetchone()
    
    if not expense:
        return jsonify({'success': False, 'message': 'Expense not found'}), 404
    
    reviewer_role = normalize_role(session.get('role'))
    review_department = expense.get('effective_department') or expense.get('department')

    # Get approval comments
    comments = sanitize_input(request.form.get('comments', ''))

    # Line managers can only approve requests from their own department.
    if reviewer_role == 'line_manager' and review_department != session.get('department'):
        flash('You can only review requests from your department', 'danger')
        cursor.close()
        return redirect(redirect_target)

    # Escalate high-value requests to finance manager instead of finalizing.
    if reviewer_role == 'line_manager' and float(expense.get('amount') or 0) >= FINANCE_APPROVAL_THRESHOLD:
        escalation_note = f"Line Manager approved. Escalated to Finance Manager (threshold ${FINANCE_APPROVAL_THRESHOLD:.2f})."
        merged_comments = f"{escalation_note} {comments}".strip()
        cursor.execute("""
            UPDATE expenses SET comments = %s WHERE id = %s
        """, (merged_comments, expense_id))
        get_db_connection().commit()

        audit_log('FORWARD_FINANCE', 'expense', f'Escalated expense {expense_id} to finance workflow')
        cursor.close()
        flash('Request escalated to Finance Manager for final approval.', 'info')
        return redirect(redirect_target)
    
    cursor.execute("""
        UPDATE expenses SET status = 'approved', approved_by = %s, 
        approval_date = %s, comments = %s WHERE id = %s
    """, (session.get('id'), datetime.now(), comments, expense_id))
    get_db_connection().commit()
    
    audit_log('APPROVE', 'expense', f'Approved expense {expense_id}')
    
    cursor.close()
    flash('Expense approved!', 'success')
    return redirect(redirect_target)

@app.route('/expenses/<int:expense_id>/reject', methods=['POST'])
@login_required
@role_required('line_manager', 'finance_manager')
def reject_expense(expense_id):
    """Reject expense with comments."""
    return_to = (request.form.get('return_to') or '').strip()
    redirect_target = return_to if return_to.startswith('/dashboard') else url_for('view_expenses')

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("""
        SELECT e.*, COALESCE(e.department, u.department) as effective_department
        FROM expenses e
        LEFT JOIN users u ON u.id = e.user_id
        WHERE e.id = %s
    """, (expense_id,))
    expense = cursor.fetchone()
    
    if not expense:
        return jsonify({'success': False, 'message': 'Expense not found'}), 404

    reviewer_role = normalize_role(session.get('role'))
    review_department = expense.get('effective_department') or expense.get('department')
    if reviewer_role == 'line_manager' and review_department != session.get('department'):
        flash('You can only review requests from your department', 'danger')
        cursor.close()
        return redirect(redirect_target)
    
    comments = sanitize_input(request.form.get('comments', ''))
    
    cursor.execute("""
        UPDATE expenses SET status = 'rejected', approved_by = %s, 
        approval_date = %s, comments = %s WHERE id = %s
    """, (session.get('id'), datetime.now(), comments, expense_id))
    get_db_connection().commit()
    
    audit_log('REJECT', 'expense', f'Rejected expense {expense_id}')
    
    cursor.close()
    flash('Expense rejected!', 'info')
    return redirect(redirect_target)

# ============================================================================
# REPORTING & ANALYTICS
# ============================================================================

@app.route('/reports')
@login_required
@role_required('finance_manager', 'administrator')
def reports():
    """Generate reports for finance and administration roles."""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    role = normalize_role(session.get('role'))

    cursor.execute("""
        SELECT category, COUNT(*) as count, SUM(amount) as total
        FROM expenses GROUP BY category
    """)
    
    categories = cursor.fetchall()
    
    # Status breakdown
    cursor.execute("""
        SELECT status, COUNT(*) as count, SUM(amount) as total
        FROM expenses GROUP BY status
    """)
    
    statuses = cursor.fetchall()

    cursor.execute("""
        SELECT COALESCE(p.project_name, 'Unassigned') as project_name,
               COUNT(*) as count,
               COALESCE(SUM(e.amount), 0) as total
        FROM expenses e
        LEFT JOIN projects p ON p.id = e.project_id
        GROUP BY COALESCE(p.project_name, 'Unassigned')
        ORDER BY total DESC
    """)
    projects = cursor.fetchall()
    
    audit_log('VIEW', 'reports', f'Generated report as {role}')
    cursor.close()
    
    return render_template('reports.html', categories=categories, statuses=statuses, projects=projects, role=role)


@app.route('/projects', methods=['GET', 'POST'])
@login_required
@role_required('line_manager', 'finance_manager', 'administrator')
def manage_projects():
    """Create and view projects used for expense allocation."""
    role = normalize_role(session.get('role'))

    if not ensure_project_governance_schema():
        flash('Project governance settings are unavailable. Try again shortly.', 'danger')
        return redirect(url_for('dashboard'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

    def parse_iso_date(raw_value):
        value = str(raw_value or '').strip()
        if not value:
            return None
        try:
            return datetime.strptime(value[:10], '%Y-%m-%d').date()
        except ValueError:
            return None

    if request.method == 'POST':
        if role not in ['administrator', 'line_manager']:
            flash('Only administrators and line managers can create projects.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        project_name = sanitize_input(request.form.get('project_name'))
        description = sanitize_input(request.form.get('description'))
        budget_raw = (request.form.get('budget') or '0').strip()
        manager_id_raw = (request.form.get('manager_id') or '').strip()
        department_id_raw = (request.form.get('department_id') or '').strip()
        category_id_raw = (request.form.get('category_id') or '').strip()
        start_date_raw = (request.form.get('start_date') or '').strip()
        end_date_raw = (request.form.get('end_date') or '').strip()
        status = sanitize_input(request.form.get('status') or 'active').lower()

        try:
            budget = float(budget_raw)
            if budget < 0:
                raise ValueError
        except ValueError:
            flash('Project budget must be a valid non-negative number.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        if status not in ['active', 'on_hold', 'closed']:
            flash('Invalid project status.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        if not project_name:
            flash('Project name is required.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        if not category_id_raw.isdigit():
            flash('Please choose a valid category for the project.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        category_id = int(category_id_raw)
        cursor.execute(
            """
            SELECT id,
                   category_name,
                   COALESCE(requires_project, 1) as requires_project,
                   line_manager_id,
                   branch_id
            FROM expense_categories
            WHERE id = %s AND status = 'active'
            LIMIT 1
            """,
            (category_id,),
        )
        selected_category = cursor.fetchone()
        if not selected_category:
            flash('Selected category is unavailable.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        requires_project = bool(int(selected_category.get('requires_project') or 0))
        start_date = parse_iso_date(start_date_raw)
        end_date = parse_iso_date(end_date_raw)

        if (start_date_raw and not start_date) or (end_date_raw and not end_date):
            flash('Project timeframe must use valid dates.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        if requires_project and (not start_date or not end_date):
            flash('This category requires project start and end dates.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        if start_date and end_date and start_date > end_date:
            flash('Project start date cannot be after the end date.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

        manager_id = int(manager_id_raw) if manager_id_raw.isdigit() else None
        department_id = int(department_id_raw) if department_id_raw.isdigit() else None

        if role == 'line_manager':
            manager_id = int(session.get('id') or 0) or None
            if not manager_id:
                flash('Unable to identify the active line manager account.', 'danger')
                cursor.close()
                return redirect(url_for('manage_projects'))

            assigned_manager = int(selected_category.get('line_manager_id') or 0)
            if assigned_manager and assigned_manager != manager_id:
                flash('This category is assigned to a different line manager.', 'danger')
                cursor.close()
                return redirect(url_for('manage_projects'))

            selected_branch_id = int(selected_category.get('branch_id') or 0)
            if selected_branch_id and session.get('branch'):
                cursor.execute("SELECT id FROM branches WHERE branch_name = %s LIMIT 1", (session.get('branch'),))
                own_branch = cursor.fetchone() or {}
                own_branch_id = int(own_branch.get('id') or 0)
                if own_branch_id and own_branch_id != selected_branch_id:
                    flash('This category is restricted to another branch.', 'danger')
                    cursor.close()
                    return redirect(url_for('manage_projects'))

            if not department_id and session.get('department'):
                cursor.execute(
                    "SELECT id FROM departments WHERE department_name = %s AND status = 'active' LIMIT 1",
                    (session.get('department'),),
                )
                own_department = cursor.fetchone() or {}
                department_id = int(own_department.get('id') or 0) or None

        cursor.execute(
            """
            INSERT INTO projects
                (project_name, description, budget, manager_id, department_id, category_id, start_date, end_date, created_by, status)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                project_name,
                description,
                budget,
                manager_id,
                department_id,
                category_id,
                start_date,
                end_date,
                session.get('id'),
                status,
            ),
        )
        get_db_connection().commit()
        audit_log('CREATE', 'project', f'Created project: {project_name} (category={selected_category.get("category_name")})')
        flash('Project created successfully.', 'success')
        cursor.close()
        return redirect(url_for('manage_projects'))

    cursor.execute(
        """
        SELECT p.*,
               d.department_name,
               c.category_name,
               COALESCE(c.requires_project, 1) as category_requires_project,
               b.branch_name as category_branch_name,
               CONCAT(COALESCE(u.username, ''),
                      CASE WHEN u.surname IS NOT NULL AND u.surname <> '' THEN CONCAT(' ', u.surname) ELSE '' END) as manager_name,
               CONCAT(COALESCE(cu.username, ''),
                      CASE WHEN cu.surname IS NOT NULL AND cu.surname <> '' THEN CONCAT(' ', cu.surname) ELSE '' END) as creator_name,
               COALESCE(es.expense_count, 0) as expense_count,
               COALESCE(es.total_spend, 0) as total_spend
        FROM projects p
        LEFT JOIN departments d ON d.id = p.department_id
        LEFT JOIN users u ON u.id = p.manager_id
        LEFT JOIN users cu ON cu.id = p.created_by
        LEFT JOIN expense_categories c ON c.id = p.category_id
        LEFT JOIN branches b ON b.id = c.branch_id
        LEFT JOIN (
            SELECT project_id, COUNT(*) as expense_count, COALESCE(SUM(amount), 0) as total_spend
            FROM expenses
            GROUP BY project_id
        ) es ON es.project_id = p.id
        ORDER BY p.created_at DESC
        """
    )
    projects = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, username, surname, role
        FROM users
                WHERE role IN ('line_manager', 'manager', 'finance_manager', 'administrator')
          AND is_active = TRUE
        ORDER BY username ASC
        """
    )
    managers = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, username, surname
        FROM users
                WHERE role IN ('line_manager', 'manager')
          AND is_active = TRUE
        ORDER BY username ASC
        """
    )
    line_managers = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, department_name
        FROM departments
        WHERE status = 'active'
        ORDER BY department_name ASC
        """
    )
    departments = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, branch_name
        FROM branches
        WHERE status = 'active'
        ORDER BY branch_name ASC
        """
    )
    branches = cursor.fetchall()

    cursor.execute(
        """
        SELECT c.id,
               c.category_name,
               c.description,
               COALESCE(c.requires_project, 1) as requires_project,
               c.line_manager_id,
               c.branch_id,
               c.status,
               b.branch_name,
               CONCAT(COALESCE(u.username, ''),
                      CASE WHEN u.surname IS NOT NULL AND u.surname <> '' THEN CONCAT(' ', u.surname) ELSE '' END) as line_manager_name
        FROM expense_categories c
        LEFT JOIN branches b ON b.id = c.branch_id
        LEFT JOIN users u ON u.id = c.line_manager_id
        ORDER BY c.category_name ASC
        """
    )
    categories = cursor.fetchall()

    if role == 'line_manager':
        current_manager_id = int(session.get('id') or 0)
        categories = [
            item
            for item in categories
            if int(item.get('line_manager_id') or 0) in [0, current_manager_id]
        ]

    audit_log('VIEW', 'projects_list', f'Viewed projects as {role}')
    cursor.close()
    return render_template(
        'projects.html',
        projects=projects,
        managers=managers,
        departments=departments,
        branches=branches,
        categories=categories,
        line_managers=line_managers,
        role=role,
        can_create_project=role in ['administrator', 'line_manager'],
    )


@app.route('/projects/<int:project_id>/update', methods=['POST'])
@login_required
@role_required('administrator')
def update_project(project_id):
    """Update core project details including budget, category, and status."""
    ensure_project_governance_schema()

    description = sanitize_input(request.form.get('description'))
    status = sanitize_input(request.form.get('status') or 'active').lower()
    budget_raw = (request.form.get('budget') or '0').strip()
    category_id_raw = (request.form.get('category_id') or '').strip()
    start_date_raw = (request.form.get('start_date') or '').strip()
    end_date_raw = (request.form.get('end_date') or '').strip()

    def parse_iso_date(raw_value):
        value = str(raw_value or '').strip()
        if not value:
            return None
        try:
            return datetime.strptime(value[:10], '%Y-%m-%d').date()
        except ValueError:
            return None

    try:
        budget = float(budget_raw)
        if budget < 0:
            raise ValueError
    except ValueError:
        flash('Budget must be a valid non-negative number.', 'danger')
        return redirect(url_for('manage_projects'))

    if status not in ['active', 'on_hold', 'closed']:
        flash('Invalid project status.', 'danger')
        return redirect(url_for('manage_projects'))

    category_id = int(category_id_raw) if category_id_raw.isdigit() else None
    start_date = parse_iso_date(start_date_raw)
    end_date = parse_iso_date(end_date_raw)
    if (start_date_raw and not start_date) or (end_date_raw and not end_date):
        flash('Project timeframe must use valid dates.', 'danger')
        return redirect(url_for('manage_projects'))
    if start_date and end_date and start_date > end_date:
        flash('Project start date cannot be after the end date.', 'danger')
        return redirect(url_for('manage_projects'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    if category_id is not None:
        cursor.execute(
            """
            SELECT COALESCE(requires_project, 1) as requires_project
            FROM expense_categories
            WHERE id = %s
            LIMIT 1
            """,
            (category_id,),
        )
        selected_category = cursor.fetchone()
        if not selected_category:
            flash('Selected category does not exist.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))
        if bool(int(selected_category.get('requires_project') or 0)) and (not start_date or not end_date):
            flash('This category requires a start and end date.', 'danger')
            cursor.close()
            return redirect(url_for('manage_projects'))

    cursor.execute("""
        UPDATE projects
        SET description = %s,
            budget = %s,
            status = %s,
            category_id = %s,
            start_date = %s,
            end_date = %s
        WHERE id = %s
    """, (description, budget, status, category_id, start_date, end_date, project_id))
    get_db_connection().commit()
    cursor.close()

    audit_log('UPDATE', 'project', f'Updated project {project_id}')
    flash('Project updated successfully.', 'success')
    return redirect(url_for('manage_projects'))


@app.route('/projects/<int:project_id>/budget', methods=['POST'])
@login_required
@role_required('finance_manager', 'administrator')
def update_project_budget(project_id):
    """Allow finance and admin roles to set project budgets."""
    ensure_project_governance_schema()

    budget_raw = (request.form.get('budget') or '0').strip()
    note = sanitize_input(request.form.get('note') or '')
    try:
        budget_value = float(budget_raw)
        if budget_value < 0:
            raise ValueError
    except ValueError:
        flash('Budget must be a valid non-negative number.', 'danger')
        return redirect(url_for('manage_projects'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute(
        """
        UPDATE projects
        SET budget = %s,
            updated_at = NOW()
        WHERE id = %s
        """,
        (budget_value, project_id),
    )
    affected = cursor.rowcount
    get_db_connection().commit()
    cursor.close()

    if not affected:
        flash('Project not found.', 'danger')
        return redirect(url_for('manage_projects'))

    audit_details = f'Updated project {project_id} budget to {budget_value:.2f}'
    if note:
        audit_details = f'{audit_details}. Note: {note}'
    audit_log('UPDATE_BUDGET', 'project', audit_details)
    flash('Project budget updated.', 'success')
    return redirect(url_for('manage_projects'))


@app.route('/admin/master-data/branches', methods=['POST'])
@login_required
@role_required('administrator')
def create_branch():
    """Create or reactivate a branch for governance mapping."""
    ensure_project_governance_schema()

    branch_name = sanitize_input(request.form.get('branch_name') or '')
    if not branch_name:
        flash('Branch name is required.', 'danger')
        return redirect(url_for('manage_projects'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute(
        """
        INSERT INTO branches (branch_name, status)
        VALUES (%s, 'active')
        ON DUPLICATE KEY UPDATE status = VALUES(status)
        """,
        (branch_name,),
    )
    get_db_connection().commit()
    cursor.close()

    audit_log('CREATE', 'branch', f'Created or reactivated branch: {branch_name}')
    flash('Branch saved successfully.', 'success')
    return redirect(url_for('manage_projects'))


@app.route('/admin/master-data/categories', methods=['POST'])
@login_required
@role_required('administrator')
def create_expense_category():
    """Create managed expense categories and assign governance owners."""
    ensure_project_governance_schema()

    category_name = sanitize_input(request.form.get('category_name') or '')
    description = sanitize_input(request.form.get('description') or '')
    requires_project_raw = (request.form.get('requires_project') or '1').strip()
    branch_id_raw = (request.form.get('branch_id') or '').strip()
    line_manager_id_raw = (request.form.get('line_manager_id') or '').strip()

    if not category_name:
        flash('Category name is required.', 'danger')
        return redirect(url_for('manage_projects'))

    requires_project = 1 if requires_project_raw == '1' else 0
    branch_id = int(branch_id_raw) if branch_id_raw.isdigit() else None
    line_manager_id = int(line_manager_id_raw) if line_manager_id_raw.isdigit() else None

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    if branch_id is not None:
        cursor.execute("SELECT id FROM branches WHERE id = %s LIMIT 1", (branch_id,))
        if not cursor.fetchone():
            cursor.close()
            flash('Selected branch does not exist.', 'danger')
            return redirect(url_for('manage_projects'))

    if line_manager_id is not None:
        cursor.execute(
            """
            SELECT id
            FROM users
            WHERE id = %s
                            AND role IN ('line_manager', 'manager')
              AND is_active = TRUE
            LIMIT 1
            """,
            (line_manager_id,),
        )
        if not cursor.fetchone():
            cursor.close()
            flash('Selected line manager is invalid or inactive.', 'danger')
            return redirect(url_for('manage_projects'))

    cursor.execute(
        """
        INSERT INTO expense_categories
            (category_name, description, requires_project, line_manager_id, branch_id, status)
        VALUES (%s, %s, %s, %s, %s, 'active')
        ON DUPLICATE KEY UPDATE
            description = VALUES(description),
            requires_project = VALUES(requires_project),
            line_manager_id = VALUES(line_manager_id),
            branch_id = VALUES(branch_id),
            status = 'active'
        """,
        (category_name, description, requires_project, line_manager_id, branch_id),
    )
    get_db_connection().commit()
    cursor.close()

    audit_log('CREATE', 'expense_category', f'Created or updated category: {category_name}')
    flash('Category saved successfully.', 'success')
    return redirect(url_for('manage_projects'))


@app.route('/admin/master-data/categories/<int:category_id>/update', methods=['POST'])
@login_required
@role_required('administrator')
def update_expense_category(category_id):
    """Update category ownership, branch mapping, and behavior."""
    ensure_project_governance_schema()

    branch_id_raw = (request.form.get('branch_id') or '').strip()
    line_manager_id_raw = (request.form.get('line_manager_id') or '').strip()
    requires_project_raw = (request.form.get('requires_project') or '1').strip()
    status = sanitize_input(request.form.get('status') or 'active').lower()

    branch_id = int(branch_id_raw) if branch_id_raw.isdigit() else None
    line_manager_id = int(line_manager_id_raw) if line_manager_id_raw.isdigit() else None
    requires_project = 1 if requires_project_raw == '1' else 0

    if status not in ['active', 'inactive']:
        flash('Invalid category status.', 'danger')
        return redirect(url_for('manage_projects'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

    if branch_id is not None:
        cursor.execute("SELECT id FROM branches WHERE id = %s LIMIT 1", (branch_id,))
        if not cursor.fetchone():
            cursor.close()
            flash('Selected branch does not exist.', 'danger')
            return redirect(url_for('manage_projects'))

    if line_manager_id is not None:
        cursor.execute(
            """
            SELECT id
            FROM users
            WHERE id = %s
                            AND role IN ('line_manager', 'manager')
              AND is_active = TRUE
            LIMIT 1
            """,
            (line_manager_id,),
        )
        if not cursor.fetchone():
            cursor.close()
            flash('Selected line manager is invalid or inactive.', 'danger')
            return redirect(url_for('manage_projects'))

    cursor.execute(
        """
        UPDATE expense_categories
        SET line_manager_id = %s,
            branch_id = %s,
            requires_project = %s,
            status = %s,
            updated_at = NOW()
        WHERE id = %s
        """,
        (line_manager_id, branch_id, requires_project, status, category_id),
    )
    if cursor.rowcount <= 0:
        cursor.close()
        flash('Category not found.', 'danger')
        return redirect(url_for('manage_projects'))

    get_db_connection().commit()
    cursor.close()
    audit_log('UPDATE', 'expense_category', f'Updated governance for category {category_id}')
    flash('Category governance updated.', 'success')
    return redirect(url_for('manage_projects'))

# ============================================================================
# AUDIT LOG VIEWING (Admin only)
# ============================================================================

@app.route('/audit-logs')
@login_required
@role_required('audit_officer', 'administrator')
def view_audit_logs():
    """View audit logs for compliance and security oversight."""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    attendance_ready = ensure_audit_attendance_schema()
    
    # Pagination
    page = request.args.get('page', 1, type=int)
    per_page = 50
    offset = (page - 1) * per_page
    
    if attendance_ready:
        cursor.execute("""
            SELECT al.*, 
                   CASE WHEN aae.audit_log_id IS NULL THEN 0 ELSE 1 END as attended,
                   aae.attended_by,
                   aae.attended_at
            FROM audit_logs al
            LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
            ORDER BY al.timestamp DESC
            LIMIT %s OFFSET %s
        """, (per_page, offset))
    else:
        cursor.execute("""
            SELECT * FROM audit_logs
            ORDER BY timestamp DESC
            LIMIT %s OFFSET %s
        """, (per_page, offset))
    logs = cursor.fetchall()

    unattended_suspicious_count = 0
    suspicious_placeholders = ', '.join(['%s'] * len(SUSPICIOUS_AUDIT_ACTIONS))
    if attendance_ready:
        cursor.execute(f"""
            SELECT COUNT(*) as total
                        FROM audit_logs al
                        LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
                        WHERE al.action IN ({suspicious_placeholders})
                            AND al.timestamp >= DATE_SUB(NOW(), INTERVAL 12 HOUR)
                            AND aae.audit_log_id IS NULL
        """, SUSPICIOUS_AUDIT_ACTIONS)
    else:
        cursor.execute(f"""
            SELECT COUNT(*) as total
            FROM audit_logs
            WHERE action IN ({suspicious_placeholders})
              AND timestamp >= DATE_SUB(NOW(), INTERVAL 12 HOUR)
        """, SUSPICIOUS_AUDIT_ACTIONS)
    unattended_row = cursor.fetchone() or {'total': 0}
    unattended_suspicious_count = int(unattended_row.get('total') or 0)
    
    cursor.execute("SELECT COUNT(*) as total FROM audit_logs")
    total = cursor.fetchone()['total']
    
    audit_log('VIEW', 'audit_logs', 'Accessed audit logs')
    cursor.close()
    
    return render_template(
        'audit_logs.html',
        logs=logs,
        page=page,
        total_pages=(total + per_page - 1) // per_page,
        unattended_suspicious_count=unattended_suspicious_count,
        attendance_ready=attendance_ready,
    )


@app.route('/audit-logs/attend-suspicious', methods=['POST'])
@login_required
@role_required('audit_officer', 'administrator')
def attend_suspicious_audit_logs():
    """Record append-only attendance events for suspicious alerts."""
    if not ensure_audit_attendance_schema():
        flash('Unable to record attendance events right now.', 'danger')
        return redirect(url_for('view_audit_logs'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    suspicious_placeholders = ', '.join(['%s'] * len(SUSPICIOUS_AUDIT_ACTIONS))
    params = [session.get('id'), datetime.now(), 'Attended from audit console', *SUSPICIOUS_AUDIT_ACTIONS]

    cursor.execute(f"""
        INSERT IGNORE INTO audit_attendance_events (audit_log_id, attended_by, attended_at, note)
        SELECT al.id, %s, %s, %s
        FROM audit_logs al
        LEFT JOIN audit_attendance_events aae ON aae.audit_log_id = al.id
        WHERE al.action IN ({suspicious_placeholders})
          AND al.timestamp >= DATE_SUB(NOW(), INTERVAL 12 HOUR)
          AND aae.audit_log_id IS NULL
    """, params)
    updated_rows = cursor.rowcount
    get_db_connection().commit()
    cursor.close()

    audit_log('ATTEND_SUSPICIOUS', 'audit_attendance_events', f'Recorded attendance for {updated_rows} suspicious activities')

    if updated_rows:
        flash(f'{updated_rows} suspicious activities marked as attended.', 'success')
    else:
        flash('No unattended suspicious activities found.', 'info')
    return redirect(url_for('view_audit_logs'))


@app.route('/audit-logs/financial')
@login_required
@role_required('audit_officer', 'administrator')
def view_financial_audit():
    """Provide financial-audit analytics for anomaly and budget checks."""
    ensure_project_governance_schema()

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

    cursor.execute(
        """
        SELECT p.id,
               p.project_name,
               COALESCE(p.budget, 0) as budget,
               COALESCE(SUM(CASE WHEN e.status IN ('approved', 'pending') THEN e.amount ELSE 0 END), 0) as committed,
               COALESCE(SUM(CASE WHEN e.status = 'approved' THEN e.amount ELSE 0 END), 0) as approved_total,
               COALESCE(SUM(CASE WHEN e.status = 'pending' THEN e.amount ELSE 0 END), 0) as pending_total,
               COALESCE(SUM(CASE WHEN e.status = 'rejected' THEN e.amount ELSE 0 END), 0) as rejected_total,
               COUNT(e.id) as request_count
        FROM projects p
        LEFT JOIN expenses e ON e.project_id = p.id
        GROUP BY p.id, p.project_name, p.budget
        ORDER BY committed DESC
        LIMIT 24
        """
    )
    project_rows = cursor.fetchall()
    project_audit = []
    for row in project_rows:
        budget_value = float(row.get('budget') or 0)
        committed_value = float(row.get('committed') or 0)
        utilization = (committed_value / budget_value * 100.0) if budget_value > 0 else 0.0
        project_audit.append(
            {
                **row,
                'utilization_percent': round(utilization, 2),
                'variance': round(budget_value - committed_value, 2),
                'is_over_budget': budget_value > 0 and committed_value > budget_value,
            }
        )

    cursor.execute(
        """
        SELECT COALESCE(category, 'Unspecified') as category,
               COUNT(*) as total_requests,
               COALESCE(SUM(amount), 0) as total_amount,
               COALESCE(SUM(CASE WHEN status = 'pending' THEN amount ELSE 0 END), 0) as pending_amount,
               COALESCE(SUM(CASE WHEN status = 'approved' THEN amount ELSE 0 END), 0) as approved_amount,
               COALESCE(SUM(CASE WHEN status = 'rejected' THEN amount ELSE 0 END), 0) as rejected_amount
        FROM expenses
        GROUP BY COALESCE(category, 'Unspecified')
        ORDER BY total_amount DESC
        LIMIT 20
        """
    )
    category_audit = cursor.fetchall()

    cursor.execute(
        """
        SELECT e.id,
               e.title,
               e.amount,
               e.status,
               e.expense_date,
               e.receipt_path,
               COALESCE(p.project_name, 'Unassigned') as project_name,
               CONCAT(COALESCE(u.username, ''),
                      CASE WHEN u.surname IS NOT NULL AND u.surname <> '' THEN CONCAT(' ', u.surname) ELSE '' END) as employee
        FROM expenses e
        LEFT JOIN users u ON u.id = e.user_id
        LEFT JOIN projects p ON p.id = e.project_id
        WHERE e.amount >= %s
           OR ((e.receipt_path IS NULL OR e.receipt_path = '') AND e.amount >= %s)
        ORDER BY e.amount DESC, e.created_at DESC
        LIMIT 20
        """,
        (FINANCE_APPROVAL_THRESHOLD * 2, FINANCE_APPROVAL_THRESHOLD),
    )
    anomaly_expenses = cursor.fetchall()

    cursor.execute(
        """
        SELECT title,
               amount,
               expense_date,
               COUNT(*) as duplicates
        FROM expenses
        GROUP BY title, amount, expense_date
        HAVING COUNT(*) > 1
        ORDER BY duplicates DESC, amount DESC
        LIMIT 12
        """
    )
    duplicate_clusters = cursor.fetchall()

    cursor.execute(
        """
        SELECT COUNT(*) as total,
               COALESCE(SUM(amount), 0) as total_amount
        FROM expenses
        WHERE status = 'pending'
          AND created_at < DATE_SUB(NOW(), INTERVAL 7 DAY)
        """
    )
    overdue_pending = cursor.fetchone() or {'total': 0, 'total_amount': 0}

    cursor.execute(
        """
        SELECT COUNT(*) as total,
               COALESCE(SUM(amount), 0) as total_amount
        FROM expenses
        WHERE receipt_path IS NULL OR receipt_path = ''
        """
    )
    missing_receipts = cursor.fetchone() or {'total': 0, 'total_amount': 0}

    total_budget = round(sum(float(item.get('budget') or 0) for item in project_audit), 2)
    total_committed = round(sum(float(item.get('committed') or 0) for item in project_audit), 2)
    over_budget_projects = sum(1 for item in project_audit if item.get('is_over_budget'))

    cursor.close()

    audit_log('VIEW', 'financial_audit', 'Accessed financial audit analytics')
    return render_template(
        'financial_audit.html',
        project_audit=project_audit,
        category_audit=category_audit,
        anomaly_expenses=anomaly_expenses,
        duplicate_clusters=duplicate_clusters,
        overdue_pending=overdue_pending,
        missing_receipts=missing_receipts,
        total_budget=total_budget,
        total_committed=total_committed,
        over_budget_projects=over_budget_projects,
    )

# ============================================================================
# USER MANAGEMENT (Admin only)
# ============================================================================

@app.route('/admin/users')
@login_required
@role_required('administrator')
def manage_users():
    """Manage users (admin only)"""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT * FROM users ORDER BY created_at DESC")
    users = cursor.fetchall()
    for user in users:
        user['phone_number'] = decrypt_sensitive_value(user.get('phone_number'))
    
    audit_log('VIEW', 'users_list', 'Accessed user management')
    cursor.close()
    
    return render_template('manage_users.html', users=users)

@app.route('/admin/users/<int:user_id>/change-role', methods=['POST'])
@login_required
@role_required('administrator')
def change_user_role(user_id):
    """Change user role (administrator only)."""
    new_role = sanitize_input(request.form.get('role'))
    new_role = normalize_role(new_role)
    
    if new_role not in ['employee', 'line_manager', 'finance_manager', 'administrator', 'audit_officer']:
        flash('Invalid role', 'danger')
        return redirect(url_for('manage_users'))
    
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT username, email, role FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if not user:
        flash('User not found.', 'danger')
        cursor.close()
        return redirect(url_for('manage_users'))

    cursor.execute("UPDATE users SET role = %s WHERE id = %s", (new_role, user_id))
    get_db_connection().commit()
    
    audit_log('UPDATE', 'user_role', f"Changed user {user_id} role from {user.get('role')} to {new_role}")
    notify_user_role_assignment(user.get('email'), user.get('username'), new_role)
    
    flash('User role updated!', 'success')
    cursor.close()
    return redirect(url_for('manage_users'))


@app.route('/admin/users/<int:user_id>/reset-password', methods=['POST'])
@login_required
@role_required('administrator')
def admin_reset_user_password(user_id):
    """Reset user password (administrator only)."""
    if int(session.get('id') or 0) == user_id:
        flash('Use your profile page to change your own password.', 'warning')
        return redirect(url_for('manage_users'))

    temp_password = f"Temp@{uuid4().hex[:6]}1"
    hashed_password = hash_password(temp_password)

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT username FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if not user:
        flash('User not found.', 'danger')
        cursor.close()
        return redirect(url_for('manage_users'))

    cursor.execute("UPDATE users SET password = %s WHERE id = %s", (hashed_password, user_id))
    get_db_connection().commit()
    cursor.close()

    audit_log('PASSWORD_RESET', 'user_account', f"Administrator reset password for user {user.get('username')} ({user_id})")
    flash(f"Temporary password for {user.get('username')}: {temp_password}", 'warning')
    return redirect(url_for('manage_users'))


@app.route('/admin/users/<int:user_id>/toggle-active', methods=['POST'])
@login_required
@role_required('administrator')
def toggle_user_active(user_id):
    """Activate or deactivate a user account (administrator only)."""
    if int(session.get('id') or 0) == user_id:
        flash('You cannot deactivate your own account.', 'danger')
        return redirect(url_for('manage_users'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT is_active, username, email FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if not user:
        flash('User not found.', 'danger')
        cursor.close()
        return redirect(url_for('manage_users'))

    new_status = not bool(user.get('is_active'))
    status_value = 'active' if new_status else 'inactive'
    cursor.execute("UPDATE users SET is_active = %s, status = %s WHERE id = %s", (new_status, status_value, user_id))
    get_db_connection().commit()

    action = 'ACTIVATE_USER' if new_status else 'DEACTIVATE_USER'
    audit_log(action, 'user_account', f"Changed active status for user {user.get('username')} ({user_id})")
    notify_user_account_status_change(user.get('email'), user.get('username'), new_status)
    flash('User status updated successfully.', 'success')
    cursor.close()
    return redirect(url_for('manage_users'))


@app.route('/admin/users/<int:user_id>/delete', methods=['POST'])
@login_required
@role_required('administrator')
def delete_user(user_id):
    """Delete user account (administrator only)."""
    if int(session.get('id') or 0) == user_id:
        flash('You cannot delete your own account.', 'danger')
        return redirect(url_for('manage_users'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT username FROM users WHERE id = %s", (user_id,))
    user = cursor.fetchone()
    if not user:
        flash('User not found.', 'danger')
        cursor.close()
        return redirect(url_for('manage_users'))

    cursor.execute("DELETE FROM users WHERE id = %s", (user_id,))
    get_db_connection().commit()
    audit_log('DELETE_USER', 'user_account', f"Deleted user {user.get('username')} ({user_id})")
    flash('User account deleted successfully.', 'success')
    cursor.close()
    return redirect(url_for('manage_users'))


@app.route('/admin/settings', methods=['GET', 'POST'])
@login_required
@role_required('administrator')
def configure_system_settings():
    """Configure application/security settings (administrator only)."""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)

    if request.method == 'POST':
        for key, value in request.form.items():
            if key == CSRF_FIELD_NAME:
                continue
            safe_key = sanitize_input(key)
            safe_value = sanitize_input(value)
            cursor.execute("""
                UPDATE security_settings
                SET setting_value = %s
                WHERE setting_key = %s
            """, (safe_value, safe_key))

        get_db_connection().commit()
        audit_log('UPDATE', 'system_settings', 'Updated system configuration settings')
        flash('System settings updated successfully.', 'success')

    cursor.execute("SELECT * FROM security_settings ORDER BY setting_key ASC")
    settings = cursor.fetchall()
    cursor.close()

    return render_template('system_settings.html', settings=settings)


@app.route('/help')
@login_required
def usage_guide():
    """Display a role-aware usage guide for the system."""
    current_role = normalize_role(session.get('role'))
    audit_log('VIEW', 'usage_guide', f'Opened usage guide as {current_role}')
    return render_template('help.html', role=current_role)

# ============================================================================
# PROFILE MANAGEMENT
# ============================================================================

@app.route('/profile')
@login_required
def profile():
    """View and edit user profile"""
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT * FROM users WHERE id = %s", (session.get('id'),))
    user = cursor.fetchone()
    cursor.close()

    if user:
        user['phone_number'] = decrypt_sensitive_value(user.get('phone_number'))
    
    return render_template('profile.html', user=user)


@app.route('/profile/update', methods=['POST'])
@login_required
def update_profile():
    """Update user profile attributes."""
    username = sanitize_input(request.form.get('username'))
    surname = sanitize_input(request.form.get('surname'))
    phone_number = sanitize_input(request.form.get('phone_number'))
    department = sanitize_input(request.form.get('department'))
    branch = sanitize_input(request.form.get('branch'))

    if not username:
        flash('Name is required.', 'danger')
        return redirect(url_for('profile'))

    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("""
        UPDATE users
        SET username = %s,
            surname = %s,
            phone_number = %s,
            department = %s,
            branch = %s
        WHERE id = %s
    """, (
        username,
        surname or None,
        encrypt_sensitive_value(phone_number),
        department or None,
        branch or None,
        session.get('id')
    ))
    get_db_connection().commit()
    cursor.close()

    session['username'] = username
    session['surname'] = surname
    session['department'] = department
    session['branch'] = branch

    audit_log('UPDATE', 'profile', 'User updated profile information')
    flash('Profile updated successfully.', 'success')
    return redirect(url_for('profile'))

@app.route('/profile/change-password', methods=['POST'])
@login_required
def change_password():
    """Change user password"""
    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')
    confirm_password = request.form.get('confirm_password')
    
    cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
    cursor.execute("SELECT password FROM users WHERE id = %s", (session.get('id'),))
    user = cursor.fetchone()

    if not user:
        flash('User account not found.', 'danger')
        cursor.close()
        return redirect(url_for('profile'))
    
    if not verify_password(user.get('password'), current_password):
        flash('Current password is incorrect!', 'danger')
    elif new_password != confirm_password:
        flash('New passwords do not match!', 'danger')
    else:
        is_strong, message = validate_password(new_password)
        if not is_strong:
            flash(message, 'danger')
        else:
            hashed_password = hash_password(new_password)
            cursor.execute("UPDATE users SET password = %s WHERE id = %s", 
                          (hashed_password, session.get('id')))
            get_db_connection().commit()
            
            audit_log('PASSWORD_RESET', 'password', 'User changed password')
            flash('Password changed successfully!', 'success')
    
    cursor.close()
    return redirect(url_for('profile'))

# ============================================================================
# ERROR HANDLING
# ============================================================================

@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(error):
    """Handle 500 errors"""
    audit_logger.error(f"Internal server error on {request.path}: {error}")
    return render_template('500.html'), 500


@app.errorhandler(413)
def payload_too_large(error):
    """Handle oversized payloads without exposing internals."""
    max_size_mb = max(1, MAX_RECEIPT_SIZE_BYTES // (1024 * 1024))
    flash(f'Upload too large. Maximum allowed file size is {max_size_mb} MB.', 'danger')
    fallback_route = 'dashboard' if session.get('loggedin') else 'login'
    return redirect(request.referrer or url_for(fallback_route))

# ============================================================================
# SESSION MANAGEMENT
# ============================================================================

@app.before_request
def session_timeout():
    """Set session timeout to 30 minutes"""
    session.permanent = True
    current_role = session.get('role')
    if isinstance(current_role, str):
        normalized_role = normalize_role(current_role)
        if normalized_role != current_role:
            session['role'] = normalized_role

    run_data_retention_job()

    if not session.get('loggedin'):
        return

    if request.endpoint in ['login', 'register', 'static']:
        return

    session_token = session.get('session_token')
    if not session_token:
        clear_authenticated_session()
        flash('Your session is invalid. Please login again.', 'warning')
        return redirect(url_for('login'))

    token_digest = session_token_digest(session_token)

    cursor = None
    try:
        cursor = get_db_connection().cursor(MySQLdb.cursors.DictCursor)
        cursor.execute("""
            SELECT id
            FROM user_sessions
            WHERE token = %s
              AND terminated_at IS NULL
              AND expires_at > %s
            LIMIT 1
                """, (token_digest, datetime.now()))
        active_session = cursor.fetchone()

        if not active_session:
            clear_authenticated_session()
            flash('Your session has expired. Please login again.', 'warning')
            return redirect(url_for('login'))

        cursor.execute("""
            UPDATE user_sessions
            SET expires_at = %s
            WHERE token = %s
        """, (datetime.now() + timedelta(minutes=DEFAULT_SESSION_TIMEOUT_MINUTES), token_digest))
        get_db_connection().commit()
    except Exception as exc:
        audit_logger.error(f"Session validation warning: {exc}")
    finally:
        if cursor is not None:
            cursor.close()

if __name__ == '__main__':
    app.run(debug=False, host='0.0.0.0', port=int(os.environ.get('PORT', 5001)))
