# Expense Management System
## Security and Privacy by Design Implementation

A multi-role web application demonstrating Security and Privacy by Design (SPbD) principles for managing organizational expenses. This system implements role-based access control, encryption, audit logging, and privacy-preserving features aligned with international frameworks including GDPR, NIST SSDF, and OWASP ASVS.

**Author:** Solomon Mupona (R223993C)  
**Institution:** University of Zimbabwe, Faculty of Computer Engineering, Informatics and Communication  
**Topic:** Embedding Security and Privacy by Design in Web Application Development: A Developer-Centric Case Study Using a Multi-Role Expense Management System

---

## 🚀 Features

### Security Controls
- **Authentication & Authorization**
  - Secure password hashing with bcrypt (unique salt per password)
  - Role-based access control (RBAC): Employee, Line Manager, Finance Manager, Audit Officer, Administrator
  - Session management with 30-minute inactivity timeout and server-side token validation
  - Secure cookie defaults (`HttpOnly`, `SameSite`, optional `Secure`)
  - Login attempt tracking with temporary lockout controls
  - CSRF token protection on all state-changing forms

- **Data Protection**
  - End-to-end encryption for sensitive data (Fernet)
  - HTTPS-ready application structure
  - Input validation and sanitization
  - SQL injection prevention through parameterized queries

- **Audit & Compliance**
  - Comprehensive audit logging of all user actions
  - Daily rotating audit log files with retention backups
  - Forensic analysis capabilities
  - GDPR-compliant consent tracking
  - Data access logs for privacy auditing
  - Timezone-aware timestamp recording

- **Access Control**
  - Fine-grained permission management
  - Resource-level authorization checks
  - Department-based access restrictions
  - Unauthorized access detection and logging

### Privacy Features
- **Data Minimization**
  - Only necessary data is collected and stored
  - Encrypted storage of sensitive information
  - Clear data retention policies

- **Purpose Limitation**
  - Data is used only for stated business purposes
  - Purpose tracking in consent logs
  - Access logs show why data was accessed

- **User Control**
  - Profile management and password changes
  - Consent tracking and management
  - Data visibility based on role and department
  - Secure password reset mechanism

### Functional Features
- **Expense Management**
  - Submit, track, and manage expense claims
  - Multi-step approval workflow
  - Category-based organization
  - Receipt and attachment support

- **Reporting & Analytics**
  - Expense analytics by category
  - Status breakdown reporting
  - Department-level summaries
  - Chart.js visualizations

- **User Management** (Admin only)
  - User account management
  - Role assignment and modification
  - Activity monitoring
  - Security settings management

- **Audit & Monitoring**
  - Real-time audit logging
  - Activity reports and exports
  - Failed login tracking
  - IP address logging

---

## 📋 System Architecture

### Technology Stack
- **Backend:** Flask (Python web framework)
- **Database:** MySQL 5.7+
- **Frontend:** Bootstrap 5, Chart.js, Vanilla JavaScript
- **Security:** Werkzeug, Cryptography library, PyJWT
- **Logging:** Python logging module
- **ORM:** MySQLdb cursor-based queries

### Database Schema
```
Users
├── id (PK)
├── username
├── email (UNIQUE)
├── password (hashed)
├── role (employee, manager, admin)
├── department
├── phone_number
├── is_active
├── created_at
├── updated_at
├── last_login
└── two_factor_enabled

Expenses
├── id (PK)
├── user_id (FK)
├── title
├── description
├── amount
├── category
├── expense_date
├── status (pending, approved, rejected)
├── created_at
├── approval_date
├── approved_by (FK)
├── comments
└── department

Audit Logs
├── id (PK)
├── user_id (FK)
├── username
├── action
├── resource
├── details
├── ip_address
├── timestamp
└── status

Consent Logs
├── id (PK)
├── user_id (FK)
├── consent_type
├── given
├── timestamp
├── ip_address
└── user_agent

Data Access Logs
├── id (PK)
├── accessing_user_id (FK)
├── accessed_resource_type
├── accessed_resource_id
├── purpose
└── timestamp

Security Settings
├── id (PK)
├── setting_key (UNIQUE)
├── setting_value
├── description
└── updated_at

Login Attempts
├── id (PK)
├── email
├── ip_address
├── attempt_time
└── success
```

### Role Permissions Matrix

| Feature | Employee | Manager | Admin |
|---------|----------|---------|-------|
| Submit Expenses | ✓ | ✓ | ✓ |
| View Own Expenses | ✓ | ✓ | ✓ |
| View Department Expenses | ✗ | ✓ | ✓ |
| View All Expenses | ✗ | ✗ | ✓ |
| Approve Expenses | ✗ | ✓ | ✓ |
| Reject Expenses | ✗ | ✓ | ✓ |
| View Reports | ✓ | ✓ | ✓ |
| Manage Users | ✗ | ✗ | ✓ |
| View Audit Logs | ✗ | ✗ | ✓ |
| Change Password | ✓ | ✓ | ✓ |

---

## 🔧 Installation & Setup

### Prerequisites
- Python 3.8+
- MySQL 5.7 or MariaDB 10.3+
- pip (Python package manager)
- Git (optional)

### Quick Start (5 minutes)

#### Option 1: Using Docker (Recommended)
```bash
# Clone or extract the application
cd expense-management-system

# Build Docker image
docker-compose build

# Start the application
docker-compose up -d

# Initialize database
docker-compose exec web python init_db.py

# Access the application
# Open browser: http://localhost:5000
```

#### Option 2: Manual Installation

1. **Install Python Dependencies**
```bash
pip install -r requirements.txt
```

2. **Set Up MySQL Database**
```bash
# Connect to MySQL
mysql -u root -p

# Create database and user (if needed)
CREATE DATABASE expense_management_db;
CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';
GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';
FLUSH PRIVILEGES;
```

3. **Configure Environment Variables**
```bash
# Copy example environment file
cp .env.example .env

# Edit .env with your configuration
nano .env
```

Edit `.env`:
```
MYSQL_HOST=localhost
MYSQL_USER=expense_user
MYSQL_PASSWORD=secure_password
MYSQL_DB=expense_management_db
SECRET_KEY=your-secret-key-change-this
ENCRYPTION_KEY=your-encryption-key-32-chars
FLASK_ENV=production
```

4. **Initialize Database**
```bash
python init_db.py
```

5. **Run the Application**
```bash
python app.py
```

The application will be available at `http://localhost:5000`

---

## 👤 Test Accounts (Evaluation)

The project uses **real email accounts** for testing (MFA and verification mail work).  
No `@expenses.local` demo users are seeded.

| Role | Email | Password |
|------|-------|----------|
| Administrator | `solomonmupona0@gmail.com` | `Admin@123` |
| Line Manager | `solomon.mupona@students.uz.ac.zw` | `Manager@123` |
| Finance Manager | `doesntmatter.chigubu@students.uz.ac.zw` | `Finance@123` |
| Employee | `clayton.john@students.uz.ac.zw` | `Employee@123` |
| Line Manager | `sokosolo2211@gmail.com` | `Manager@123` |
| Employee | `marketplacebamboo@gmail.com` | `Employee@123` |

Reset or verify:

```bash
python init_db.py
```

---

## 📱 Using the Application

### For Employees
1. **Register/Login** with your email and strong password
2. **Submit Expense** - Fill in expense details, category, and amount
3. **Track Status** - Monitor approval status in the dashboard
4. **View Reports** - See your expense analytics
5. **Manage Profile** - Update password and personal information

### For Managers
1. **Review Expenses** - See expenses submitted by your department
2. **Approve/Reject** - Take action on pending expenses with comments
3. **Generate Reports** - View department expense analytics
4. **Monitor Compliance** - Check audit logs and security status

### For Administrators
1. **Manage Users** - Create, modify, and assign roles to users
2. **Monitor System** - View comprehensive audit logs
3. **Configure Security** - Adjust security settings and policies
4. **Ensure Compliance** - Verify adherence to SPbD principles
5. **Generate Reports** - Create system-wide analytics and compliance reports

---

## 🔒 Security Best Practices

### Password Requirements
- Minimum 8 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one digit
- No dictionary words or personal information

### Session Security
- 30-minute inactivity timeout
- Secure session cookies
- Automatic logout on timeout
- Session termination on logout

### Data Protection
- All passwords hashed with Werkzeug PBKDF2
- Sensitive data encrypted at rest
- HTTPS recommended in production
- SQL injection prevention through parameterized queries
- XSS prevention through input sanitization

### Access Control
- Role-based access enforcement
- Department-based restrictions
- Authorization checks on every sensitive operation
- Detailed permission matrix

### Audit & Monitoring
- All actions logged with timestamp, user, action, resource
- IP address logging for forensic analysis
- Failed login tracking
- Unauthorized access detection
- Audit log retention for compliance

---

## 🛠️ Configuration

### Security Settings (Database)
Located in `security_settings` table:

```sql
-- View current settings
SELECT * FROM security_settings;

-- Update password minimum length
UPDATE security_settings SET setting_value = '10' 
WHERE setting_key = 'password_min_length';

-- Enable two-factor authentication requirement
UPDATE security_settings SET setting_value = 'true' 
WHERE setting_key = 'require_two_factor';
```

### Environment Variables
```
MYSQL_HOST              MySQL server hostname
MYSQL_USER              Database user
MYSQL_PASSWORD          Database password
MYSQL_DB                Database name
SECRET_KEY              Flask secret key (change in production!)
ENCRYPTION_KEY          Encryption key for sensitive data
FLASK_ENV               Environment (development/production)
FLASK_DEBUG             Debug mode (false in production)
```

---

## 📊 Monitoring & Troubleshooting

### Check Logs
```bash
# View application logs
tail -f logs/app.log

# View audit logs
tail -f audit.log
```

### Database Verification
```bash
# Connect to database
mysql -u expense_user -p expense_management_db

# Check tables
SHOW TABLES;

# View user count
SELECT COUNT(*) as total_users FROM users;

# View audit log entries
SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 10;
```

### Common Issues

**Issue: Database connection refused**
- Verify MySQL is running: `sudo systemctl status mysql`
- Check credentials in `.env`
- Ensure database and user exist

**Issue: ModuleNotFoundError**
- Reinstall dependencies: `pip install -r requirements.txt`
- Use virtual environment: `python -m venv venv && source venv/bin/activate`

**Issue: Encryption errors**
- Verify `ENCRYPTION_KEY` is 32 characters
- Generate new key if needed: Python Fernet.generate_key()

---

## 🔐 Security Requirements Traceability Matrix (SRTM)

| Category | Requirement | Implementation | Status | Evidence |
|----------|-------------|-----------------|--------|----------|
| **Identity & Access Management** | | | | |
| | User authentication | Password hashing + session mgmt | ✓ | app.py:login_required |
| | Role-based access control | 3 roles with permission checks | ✓ | app.py:role_required |
| | Session management | 30-min timeout, secure cookies | ✓ | app.py:session_timeout |
| **Data Protection** | | | | |
| | Encryption at rest | Fernet symmetric encryption | ✓ | app.py:cipher_suite |
| | Encryption in transit | HTTPS-ready structure | ✓ | app.py config |
| | Input validation | Sanitization & parameterized queries | ✓ | app.py:sanitize_input |
| **Logging & Monitoring** | | | | |
| | Audit logging | All actions logged with timestamp/IP | ✓ | app.py:audit_log |
| | Failed login tracking | Logged in login_attempts table | ✓ | init_db.py |
| | Activity forensics | Detailed logs searchable by user/action | ✓ | templates/audit_logs.html |
| **Secure Configuration** | | | | |
| | Secure defaults | No plaintext secrets | ✓ | .env.example |
| | Security headers | XSS, clickjacking protections ready | ✓ | app.py |
| | Error handling | Generic error messages, logged details | ✓ | app.py:error handlers |
| **Privacy Engineering** | | | | |
| | Data minimization | Only necessary data collected | ✓ | Database schema |
| | Consent tracking | Logged in consent_logs table | ✓ | init_db.py |
| | Purpose limitation | Data access purpose recorded | ✓ | data_access_logs |
| | User rights | Password change, data viewing control | ✓ | app.py:change_password |

---

## 📈 Performance Considerations

- Database indexing on frequently queried columns (user_id, status, timestamp)
- Query optimization for large datasets
- Pagination for audit logs (50 per page)
- Session timeout to prevent resource exhaustion
- Connection pooling recommended for production

---

## 🚢 Deployment to Production

### Docker Deployment
```bash
# Build and tag image
docker build -t expense-management:latest .

# Push to registry (Docker Hub, ECR, etc.)
docker push expense-management:latest

# Run in production
docker run -d \
  -e MYSQL_HOST=db.example.com \
  -e MYSQL_USER=prod_user \
  -e MYSQL_PASSWORD=secure_password \
  -e SECRET_KEY=production_secret_key \
  -e FLASK_ENV=production \
  -p 5000:5000 \
  expense-management:latest
```

### Security Checklist
- [ ] Change all default credentials
- [ ] Set strong `SECRET_KEY` and `ENCRYPTION_KEY`
- [ ] Enable HTTPS/TLS
- [ ] Configure firewall rules
- [ ] Set up automated backups
- [ ] Enable database replication
- [ ] Configure log aggregation
- [ ] Set up intrusion detection
- [ ] Implement WAF (Web Application Firewall)
- [ ] Regular security audits and penetration testing

---

## 📚 References

- [NIST Secure Software Development Framework](https://csrc.nist.gov/publications/detail/sp/800-218/final)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
- [General Data Protection Regulation (GDPR)](https://gdpr-info.eu/)
- [Security and Privacy by Design](https://www.secureprivacybydesign.ca/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [Flask Security Best Practices](https://flask.palletsprojects.com/en/2.3.x/security/)

---

## 📞 Support & Contact

For issues, questions, or suggestions:
- Review the troubleshooting section above
- Check application logs
- Verify configuration in `.env`
- Consult security documentation

---

## 📄 License

This capstone project is developed for academic purposes as part of the University of Zimbabwe, Faculty of Computer Engineering, Informatics and Communication curriculum.

---

## 🙏 Acknowledgments

- University of Zimbabwe supervision
- NIST, OWASP, and international security frameworks
- Open-source community (Flask, Bootstrap, Chart.js)
- Security researchers and privacy advocates

---

**Last Updated:** 2024  
**Version:** 1.0.0  
**Status:** Production Ready
