#!/usr/bin/env python3
"""
Database initialization script for Expense Management System
Creates all required tables with security and privacy controls
"""

import mysql.connector
from mysql.connector import Error
import os
from datetime import datetime
import bcrypt


def hash_password(password):
    """Hash password using bcrypt and a unique salt."""
    rounds = int(os.environ.get('BCRYPT_ROUNDS', '12'))
    return bcrypt.hashpw((password or '').encode('utf-8'), bcrypt.gensalt(rounds=rounds)).decode('utf-8')


def _column_exists(cursor, db_name, table_name, column_name):
    cursor.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND COLUMN_NAME = %s
        """,
        (db_name, table_name, column_name),
    )
    return cursor.fetchone()[0] > 0


def _index_exists(cursor, db_name, table_name, index_name):
    cursor.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.STATISTICS
        WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND INDEX_NAME = %s
        """,
        (db_name, table_name, index_name),
    )
    return cursor.fetchone()[0] > 0


def _foreign_key_exists(cursor, db_name, table_name, constraint_name):
    cursor.execute(
        """
        SELECT COUNT(*)
        FROM information_schema.TABLE_CONSTRAINTS
        WHERE TABLE_SCHEMA = %s
          AND TABLE_NAME = %s
          AND CONSTRAINT_TYPE = 'FOREIGN KEY'
          AND CONSTRAINT_NAME = %s
        """,
        (db_name, table_name, constraint_name),
    )
    return cursor.fetchone()[0] > 0


def _foreign_key_for_column_exists(cursor, db_name, table_name, column_name, referenced_table):
        cursor.execute(
                """
                SELECT COUNT(*)
                FROM information_schema.KEY_COLUMN_USAGE
                WHERE TABLE_SCHEMA = %s
                    AND TABLE_NAME = %s
                    AND COLUMN_NAME = %s
                    AND REFERENCED_TABLE_NAME = %s
                """,
                (db_name, table_name, column_name, referenced_table),
        )
        return cursor.fetchone()[0] > 0


def _ensure_column(cursor, db_name, table_name, column_name, definition):
    if not _column_exists(cursor, db_name, table_name, column_name):
        cursor.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {definition}")


def _ensure_index(cursor, db_name, table_name, index_name, expression):
    if not _index_exists(cursor, db_name, table_name, index_name):
        cursor.execute(f"ALTER TABLE {table_name} ADD INDEX {index_name} ({expression})")

def create_database():
    """Create and initialize the expense management database"""
    
    # Connection configuration
    config = {
        'host': os.environ.get('MYSQL_HOST', 'localhost'),
        'user': os.environ.get('MYSQL_USER', 'root'),
        'password': os.environ.get('MYSQL_PASSWORD', ''),
    }
    
    try:
        # Connect to MySQL server
        conn = mysql.connector.connect(**config)
        cursor = conn.cursor()
        
        # Create database if it doesn't exist
        db_name = os.environ.get('MYSQL_DB', 'expense_management_db')
        cursor.execute(f"CREATE DATABASE IF NOT EXISTS {db_name}")
        cursor.execute(f"USE {db_name}")
        
        print(f"✓ Database '{db_name}' created/selected")
        
        # Create users table with security fields
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(100) NOT NULL,
                surname VARCHAR(100),
                email VARCHAR(100) NOT NULL UNIQUE,
                password VARCHAR(255) NOT NULL,
                role ENUM('employee', 'line_manager', 'finance_manager', 'administrator', 'audit_officer', 'manager', 'admin') DEFAULT 'employee',
                department VARCHAR(100),
                branch VARCHAR(100),
                phone_number VARCHAR(255),
                status ENUM('active', 'inactive') DEFAULT 'active',
                is_active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                last_login TIMESTAMP NULL,
                two_factor_enabled BOOLEAN DEFAULT FALSE,
                INDEX idx_email (email),
                INDEX idx_role (role)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created users table")

        # Ensure existing deployments support the expanded actor role model.
        cursor.execute("""
            ALTER TABLE users
            MODIFY COLUMN role ENUM('employee', 'line_manager', 'finance_manager', 'administrator', 'audit_officer', 'manager', 'admin') DEFAULT 'employee'
        """)
        _ensure_column(cursor, db_name, 'users', 'surname', 'VARCHAR(100)')
        _ensure_column(cursor, db_name, 'users', 'branch', 'VARCHAR(100)')
        cursor.execute("ALTER TABLE users MODIFY COLUMN phone_number VARCHAR(255)")
        _ensure_column(cursor, db_name, 'users', 'status', "ENUM('active', 'inactive') DEFAULT 'active'")
        cursor.execute("UPDATE users SET role = 'administrator' WHERE role = 'admin'")
        cursor.execute("UPDATE users SET role = 'line_manager' WHERE role = 'manager'")
        cursor.execute("UPDATE users SET status = 'inactive' WHERE is_active = FALSE")
        cursor.execute("UPDATE users SET status = 'active' WHERE status IS NULL OR status = ''")
        cursor.execute("UPDATE users SET branch = 'Head Office' WHERE branch IS NULL OR branch = ''")
        print("✓ Migrated legacy roles to actor model")

        # Create branch and department reference tables
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS branches (
                id INT AUTO_INCREMENT PRIMARY KEY,
                branch_name VARCHAR(100) NOT NULL UNIQUE,
                status ENUM('active', 'inactive') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created branches table")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS departments (
                id INT AUTO_INCREMENT PRIMARY KEY,
                department_name VARCHAR(100) NOT NULL UNIQUE,
                budget DECIMAL(12,2) DEFAULT 0,
                manager_id INT NULL,
                branch_id INT NULL,
                status ENUM('active', 'inactive') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                FOREIGN KEY (manager_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE SET NULL,
                INDEX idx_department_name (department_name),
                INDEX idx_department_branch (branch_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created departments table")

        # Create managed expense categories for policy controls and ownership
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS expense_categories (
                id INT AUTO_INCREMENT PRIMARY KEY,
                category_name VARCHAR(120) NOT NULL UNIQUE,
                description TEXT,
                requires_project BOOLEAN DEFAULT TRUE,
                line_manager_id INT NULL,
                branch_id INT NULL,
                status ENUM('active', 'inactive') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                FOREIGN KEY (line_manager_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (branch_id) REFERENCES branches(id) ON DELETE SET NULL,
                INDEX idx_category_status (status),
                INDEX idx_category_manager (line_manager_id),
                INDEX idx_category_branch (branch_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created expense_categories table")

        # Create projects table for expense allocations
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS projects (
                id INT AUTO_INCREMENT PRIMARY KEY,
                project_name VARCHAR(150) NOT NULL,
                description TEXT,
                budget DECIMAL(12,2) DEFAULT 0,
                manager_id INT NULL,
                department_id INT NULL,
                category_id INT NULL,
                start_date DATE NULL,
                end_date DATE NULL,
                created_by INT NULL,
                status ENUM('active', 'on_hold', 'closed') DEFAULT 'active',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                FOREIGN KEY (manager_id) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE SET NULL,
                FOREIGN KEY (category_id) REFERENCES expense_categories(id) ON DELETE SET NULL,
                FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_project_name (project_name),
                INDEX idx_project_status (status),
                INDEX idx_project_department (department_id),
                INDEX idx_project_category (category_id),
                INDEX idx_project_window (start_date, end_date)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        _ensure_column(cursor, db_name, 'projects', 'category_id', 'INT NULL')
        _ensure_column(cursor, db_name, 'projects', 'start_date', 'DATE NULL')
        _ensure_column(cursor, db_name, 'projects', 'end_date', 'DATE NULL')
        _ensure_column(cursor, db_name, 'projects', 'created_by', 'INT NULL')
        _ensure_index(cursor, db_name, 'projects', 'idx_project_category', 'category_id')
        _ensure_index(cursor, db_name, 'projects', 'idx_project_window', 'start_date, end_date')
        if not _foreign_key_for_column_exists(cursor, db_name, 'projects', 'category_id', 'expense_categories'):
            cursor.execute("""
                ALTER TABLE projects
                ADD CONSTRAINT fk_projects_category
                FOREIGN KEY (category_id) REFERENCES expense_categories(id) ON DELETE SET NULL
            """)
        if not _foreign_key_for_column_exists(cursor, db_name, 'projects', 'created_by', 'users'):
            cursor.execute("""
                ALTER TABLE projects
                ADD CONSTRAINT fk_projects_created_by
                FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
            """)
        print("✓ Created projects table")

        # Seed reference data from existing records for backward compatibility
        cursor.execute("""
            INSERT INTO branches (branch_name, status)
            VALUES ('Head Office', 'active')
            ON DUPLICATE KEY UPDATE branch_name = VALUES(branch_name)
        """)
        cursor.execute("""
            INSERT INTO branches (branch_name, status)
            SELECT DISTINCT branch, 'active'
            FROM users
            WHERE branch IS NOT NULL AND branch <> ''
            ON DUPLICATE KEY UPDATE branch_name = VALUES(branch_name)
        """)
        cursor.execute("""
            INSERT INTO departments (department_name, status)
            SELECT DISTINCT department, 'active'
            FROM users
            WHERE department IS NOT NULL AND department <> ''
            ON DUPLICATE KEY UPDATE department_name = VALUES(department_name)
        """)

        cursor.execute("SELECT id FROM projects WHERE project_name = %s LIMIT 1", ('General Operations',))
        if not cursor.fetchone():
            cursor.execute("""
                INSERT INTO projects (project_name, description, budget, status)
                VALUES (%s, %s, %s, %s)
            """, ('General Operations', 'Default project for operating expenses', 100000.00, 'active'))

        default_categories = [
            ('Travel', 'General travel and transport reimbursements', 0),
            ('Transport', 'General transport costs not tied to a project timeline', 0),
            ('Meals', 'Meal and client entertainment costs', 1),
            ('Office Supplies', 'Office consumables and related purchases', 1),
            ('Accommodation', 'Lodging and stay related costs', 1),
            ('Technology', 'Software, hardware, and technology services', 1),
            ('Training', 'Training and development spend', 1),
            ('Other', 'Miscellaneous costs requiring explicit categorization', 0),
        ]
        for category_name, description, requires_project in default_categories:
            cursor.execute(
                """
                INSERT INTO expense_categories (category_name, description, requires_project, status)
                VALUES (%s, %s, %s, 'active')
                ON DUPLICATE KEY UPDATE
                    description = VALUES(description),
                    requires_project = VALUES(requires_project),
                    status = VALUES(status)
                """,
                (category_name, description, int(requires_project)),
            )
        print("✓ Seeded reference data for branches and departments")
        
        # Create expenses table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS expenses (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                title VARCHAR(255) NOT NULL,
                description TEXT NOT NULL,
                amount DECIMAL(10, 2) NOT NULL,
                category VARCHAR(100) NOT NULL,
                expense_date DATE NOT NULL,
                receipt_path VARCHAR(255),
                status ENUM('pending', 'approved', 'rejected') DEFAULT 'pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                approved_by INT,
                approval_date TIMESTAMP NULL,
                comments TEXT,
                department VARCHAR(100),
                project_id INT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (approved_by) REFERENCES users(id) ON DELETE SET NULL,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL,
                INDEX idx_user_id (user_id),
                INDEX idx_status (status),
                INDEX idx_department (department),
                INDEX idx_project_id (project_id),
                INDEX idx_created_at (created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        _ensure_column(cursor, db_name, 'expenses', 'project_id', 'INT NULL')
        _ensure_index(cursor, db_name, 'expenses', 'idx_project_id', 'project_id')
        if not _foreign_key_for_column_exists(cursor, db_name, 'expenses', 'project_id', 'projects'):
            cursor.execute("""
                ALTER TABLE expenses
                ADD CONSTRAINT fk_expenses_project
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
            """)
        print("✓ Created expenses table")

        # Create receipts table for document metadata
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS receipts (
                id INT AUTO_INCREMENT PRIMARY KEY,
                expense_id INT NOT NULL,
                filename VARCHAR(255) NOT NULL,
                file_path VARCHAR(255) NOT NULL,
                file_size BIGINT,
                file_type VARCHAR(50),
                upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (expense_id) REFERENCES expenses(id) ON DELETE CASCADE,
                INDEX idx_receipt_expense (expense_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created receipts table")
        
        # Create audit logs table for compliance and forensics
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT,
                username VARCHAR(100),
                action VARCHAR(100) NOT NULL,
                resource VARCHAR(100) NOT NULL,
                details TEXT,
                ip_address VARCHAR(45),
                location VARCHAR(255),
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status VARCHAR(50) DEFAULT 'success',
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_user_id (user_id),
                INDEX idx_action (action),
                INDEX idx_timestamp (timestamp)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        _ensure_column(cursor, db_name, 'audit_logs', 'location', 'VARCHAR(255)')
        _ensure_column(cursor, db_name, 'audit_logs', 'attended', 'BOOLEAN DEFAULT FALSE')
        _ensure_column(cursor, db_name, 'audit_logs', 'attended_by', 'INT NULL')
        _ensure_column(cursor, db_name, 'audit_logs', 'attended_at', 'TIMESTAMP NULL')
        _ensure_index(cursor, db_name, 'audit_logs', 'idx_attended', 'attended')
        print("✓ Created audit_logs table")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_attendance_events (
                id INT AUTO_INCREMENT PRIMARY KEY,
                audit_log_id INT NOT NULL,
                attended_by INT NULL,
                attended_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                note VARCHAR(255) NULL,
                UNIQUE KEY uk_audit_attendance_log (audit_log_id),
                FOREIGN KEY (audit_log_id) REFERENCES audit_logs(id) ON DELETE CASCADE,
                FOREIGN KEY (attended_by) REFERENCES users(id) ON DELETE SET NULL,
                INDEX idx_audit_attendance_actor (attended_by),
                INDEX idx_audit_attendance_time (attended_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        cursor.execute("""
            INSERT IGNORE INTO audit_attendance_events (audit_log_id, attended_by, attended_at, note)
            SELECT id, attended_by, COALESCE(attended_at, timestamp), 'Migrated from legacy mutable attendance state'
            FROM audit_logs
            WHERE COALESCE(attended, 0) = 1
        """)
        print("✓ Created audit_attendance_events table")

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
                attended BOOLEAN DEFAULT FALSE,
                attended_by INT NULL,
                attended_at TIMESTAMP NULL,
                archived_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                INDEX idx_archive_timestamp (timestamp),
                INDEX idx_archive_action (action)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created audit_logs_archive table")

        # Create session tracking table for authentication events
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INT AUTO_INCREMENT PRIMARY KEY,
                session_id VARCHAR(64) NOT NULL UNIQUE,
                user_id INT NOT NULL,
                token VARCHAR(128) NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL,
                terminated_at TIMESTAMP NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_session_user (user_id),
                INDEX idx_session_token (token),
                INDEX idx_session_expiry (expires_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created user_sessions table")
        
        # Create consent logs table for privacy compliance
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS consent_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                consent_type VARCHAR(100) NOT NULL,
                given BOOLEAN DEFAULT FALSE,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ip_address VARCHAR(45),
                user_agent TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_user_id (user_id),
                INDEX idx_consent_type (consent_type)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created consent_logs table")
        
        # Create data access logs for privacy auditing
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS data_access_logs (
                id INT AUTO_INCREMENT PRIMARY KEY,
                accessing_user_id INT NOT NULL,
                accessed_resource_type VARCHAR(100),
                accessed_resource_id INT,
                purpose VARCHAR(255),
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (accessing_user_id) REFERENCES users(id) ON DELETE CASCADE,
                INDEX idx_accessing_user (accessing_user_id),
                INDEX idx_timestamp (timestamp)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created data_access_logs table")
        
        # Create security settings table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_settings (
                id INT AUTO_INCREMENT PRIMARY KEY,
                setting_key VARCHAR(100) NOT NULL UNIQUE,
                setting_value VARCHAR(255) NOT NULL,
                description TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created security_settings table")
        
        # Create login attempts table for brute force protection
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INT AUTO_INCREMENT PRIMARY KEY,
                email VARCHAR(100),
                ip_address VARCHAR(45),
                attempt_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                success BOOLEAN DEFAULT FALSE,
                INDEX idx_email (email),
                INDEX idx_ip_address (ip_address),
                INDEX idx_attempt_time (attempt_time)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
        """)
        print("✓ Created login_attempts table")
        
        # Insert default security settings
        cursor.execute("""
            INSERT INTO security_settings (setting_key, setting_value, description)
            VALUES 
            ('password_min_length', '8', 'Minimum password length'),
            ('session_timeout_minutes', '30', 'Session timeout in minutes'),
            ('max_login_attempts', '5', 'Maximum login attempts before lockout'),
            ('finance_approval_threshold', '1000', 'Amount threshold requiring finance manager final approval'),
            ('encryption_enabled', 'true', 'Enable data encryption'),
            ('audit_logging_enabled', 'true', 'Enable audit logging'),
            ('require_two_factor', 'false', 'Require two-factor authentication'),
            ('audit_log_retention_days', '365', 'Retention period before audit records are archived'),
            ('login_attempt_retention_days', '90', 'Retention period for login attempt telemetry'),
            ('session_record_retention_days', '30', 'Retention period for terminated session records')
            ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
        """)
        print("✓ Created security_settings with defaults")
        
        # Insert default demo users for each actor role
        default_users = [
            {
                'username': 'Admin',
                'surname': 'User',
                'email': 'admin@expenses.local',
                'password': os.environ.get('DEMO_ADMIN_PASSWORD', 'Admin@123'),
                'role': 'administrator',
                'department': 'Administration',
                'branch': 'Head Office',
            },
            {
                'username': 'Line',
                'surname': 'Manager',
                'email': 'manager@expenses.local',
                'password': os.environ.get('DEMO_MANAGER_PASSWORD', 'Manager@123'),
                'role': 'line_manager',
                'department': 'Marketing',
                'branch': 'Head Office',
            },
            {
                'username': 'Finance',
                'surname': 'Manager',
                'email': 'finance@expenses.local',
                'password': os.environ.get('DEMO_FINANCE_PASSWORD', 'Finance@123'),
                'role': 'finance_manager',
                'department': 'Finance',
                'branch': 'Head Office',
            },
            {
                'username': 'Audit',
                'surname': 'Officer',
                'email': 'audit@expenses.local',
                'password': os.environ.get('DEMO_AUDIT_PASSWORD', 'Audit@123'),
                'role': 'audit_officer',
                'department': 'Compliance',
                'branch': 'Head Office',
            },
            {
                'username': 'Employee',
                'surname': 'Tester',
                'email': 'employee@expenses.local',
                'password': os.environ.get('DEMO_EMPLOYEE_PASSWORD', 'Employee@123'),
                'role': 'employee',
                'department': 'Marketing',
                'branch': 'Head Office',
            },
        ]

        for user in default_users:
            hashed_password = hash_password(user['password'])
            cursor.execute("""
                INSERT INTO users (username, surname, email, password, role, department, branch, status, is_active)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'active', TRUE)
                ON DUPLICATE KEY UPDATE
                    username = VALUES(username),
                    surname = VALUES(surname),
                    password = VALUES(password),
                    role = VALUES(role),
                    department = VALUES(department),
                    branch = VALUES(branch),
                    status = VALUES(status),
                    is_active = VALUES(is_active)
            """, (
                user['username'],
                user['surname'],
                user['email'],
                hashed_password,
                user['role'],
                user['department'],
                user['branch'],
            ))
        print("✓ Created/updated default demo users")
        
        conn.commit()
        cursor.close()
        conn.close()
        
        print("\n✓ Database initialization completed successfully!")
        print("\nDefault user credentials:")
        for user in default_users:
            print(f"  {user['role']}: {user['email']} / {user['password']}")
        print("\nPlease change these default passwords after first login!")
        
    except Error as e:
        print(f"✗ Error: {e}")
        raise

if __name__ == '__main__':
    create_database()
