# Installation Guide - Expense Management System

## Quick Start Options

Choose one of the following methods to get started:

### Option 1: Docker (Recommended - Simplest)
### Option 2: Automated Setup Script
### Option 3: Manual Installation

---

## Option 1: Docker Installation (Recommended)

**Requirements:**
- Docker (https://www.docker.com/products/docker-desktop)
- 10 GB free disk space

**Steps:**

1. **Extract the application**
   ```bash
   cd expense-management-system
   ```

2. **Update environment variables** (Optional but recommended)
   ```bash
   # Edit docker-compose.yml and change:
   # - MYSQL_ROOT_PASSWORD
   # - MYSQL_PASSWORD
   # - SECRET_KEY (must be random, 32+ characters)
   # - ENCRYPTION_KEY (must be 32 characters)
   ```

3. **Build and start containers**
   ```bash
   docker-compose up -d
   ```

4. **Initialize database**
   ```bash
   docker-compose exec web python init_db.py
   ```

5. **Access the application**
   - Open your browser: http://localhost:5000
   - Sign in with a project test account (see **Test accounts** below)

6. **Stop the application** (when done)
   ```bash
   docker-compose down
   ```

**Troubleshooting Docker:**

If port 5000 is already in use:
```bash
# Change port in docker-compose.yml: "5000:5000" → "8000:5000"
# Then access: http://localhost:8000
```

If MySQL connection fails:
```bash
# Check database status
docker-compose logs db

# Wait 30 seconds for MySQL to fully start, then retry init_db.py
```

---

## Option 2: Automated Setup Script

### On Linux/macOS:

**Requirements:**
- Python 3.8+
- MySQL 5.7+ (must be running separately)
- Bash shell

**Steps:**

1. **Make setup script executable**
   ```bash
   chmod +x setup.sh
   ```

2. **Run setup script**
   ```bash
   ./setup.sh
   ```

3. **Create MySQL database** (separate terminal)
   ```bash
   mysql -u root -p
   ```
   
   Then execute:
   ```sql
   CREATE DATABASE expense_management_db;
   CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';
   GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';
   FLUSH PRIVILEGES;
   EXIT;
   ```

4. **Edit configuration**
   ```bash
   nano .env
   ```
   
   Update:
   - `MYSQL_HOST=localhost` (or your MySQL server)
   - `MYSQL_USER=expense_user`
   - `MYSQL_PASSWORD=secure_password` (must match above)
   - `SECRET_KEY=` (generate random 32+ character string)
   - `ENCRYPTION_KEY=` (generate random 32 character string)

5. **Initialize database**
   ```bash
   source venv/bin/activate
   python init_db.py
   ```

6. **Run application**
   ```bash
   python app.py
   ```

7. **Access the application**
   - Open browser: http://localhost:5000
   - Sign in with a project test account (see **Test accounts** at the end of this guide)

### On Windows:

**Requirements:**
- Python 3.8+ (from https://www.python.org)
- MySQL 5.7+ (from https://www.mysql.com or MariaDB from https://mariadb.org)
- Administrator privileges

**Steps:**

1. **Run setup script**
   ```cmd
   setup.bat
   ```

2. **Create MySQL database** (Command Prompt)
   ```cmd
   mysql -u root -p
   ```
   
   Then execute:
   ```sql
   CREATE DATABASE expense_management_db;
   CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';
   GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';
   FLUSH PRIVILEGES;
   EXIT;
   ```

3. **Edit configuration**
   ```cmd
   notepad .env
   ```
   
   Update as described above.

4. **Initialize database**
   ```cmd
   venv\Scripts\activate.bat
   python init_db.py
   ```

5. **Run application**
   ```cmd
   python app.py
   ```

6. **Access the application**
   - Open browser: http://localhost:5000

---

## Option 3: Manual Installation

### Step 1: Install Python Dependencies

```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
# On Linux/macOS:
source venv/bin/activate

# On Windows:
venv\Scripts\activate.bat

# Install dependencies
pip install -r requirements.txt
```

### Step 2: Set Up MySQL Database

```bash
# Connect to MySQL
mysql -u root -p

# Create database and user
CREATE DATABASE expense_management_db;
CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';
GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';
FLUSH PRIVILEGES;
EXIT;
```

### Step 3: Configure Application

1. **Copy environment file**
   ```bash
   cp .env.example .env
   ```

2. **Edit configuration**
   ```bash
   nano .env  # or use your preferred editor
   ```

3. **Generate secure keys**
   
   For `SECRET_KEY` (32+ random characters):
   ```python
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
   
   For `ENCRYPTION_KEY` (32 characters for Fernet):
   ```python
   python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

4. **Update .env with your values**
   ```
   MYSQL_HOST=localhost
   MYSQL_USER=expense_user
   MYSQL_PASSWORD=secure_password
   MYSQL_DB=expense_management_db
   SECRET_KEY=<paste_generated_key_here>
   ENCRYPTION_KEY=<paste_generated_encryption_key_here>
   FLASK_ENV=production
   FLASK_DEBUG=0
   ```

### Step 4: Initialize Database

```bash
# Make sure virtual environment is activated
python init_db.py
```

You should see:
```
✓ Database 'expense_management_db' created/selected
✓ Created users table
✓ Created expenses table
✓ Created audit_logs table
✓ Created consent_logs table
✓ Created data_access_logs table
✓ Created security_settings table
✓ Created login_attempts table
✓ Created security_settings with defaults

✓ Database initialization completed successfully!
```

No `@expenses.local` demo users are seeded. Register accounts via `/register` or use the project test accounts below.

### Step 5: Run Application

```bash
python app.py
```

You should see:
```
WARNING in werkzeug: This is a development server. Do not use it in production. Use a production WSGI server instead.
Running on http://0.0.0.0:5000
```

### Step 6: Access Application

1. **Open your browser**
   - http://localhost:5000

2. **Sign in with a project test account** (real emails — MFA mail works)

| Role | Email | Password |
|------|-------|----------|
| Administrator | `solomonmupona0@gmail.com` | `Admin@123` |
| Line Manager | `solomon.mupona@students.uz.ac.zw` | `Manager@123` |
| Finance Manager | `doesntmatter.chigubu@students.uz.ac.zw` | `Finance@123` |
| Employee | `clayton.john@students.uz.ac.zw` | `Employee@123` |
| Line Manager | `sokosolo2211@gmail.com` | `Manager@123` |
| Employee | `marketplacebamboo@gmail.com` | `Employee@123` |

Verify or reset:

```bash
python init_db.py
```

---

## Test accounts

Same table as Step 6. The administrator account (`solomonmupona0@gmail.com`) is used for settings screenshots and system configuration testing. Privileged roles (line manager, finance manager, administrator) require MFA email verification at login when `MFA_ENABLED=1`.

To reset the database and default users, re-run `python init_db.py` (see notes in that script for your environment).

---

## Troubleshooting

### Problem: "ModuleNotFoundError: No module named 'flask'"
**Solution:** Ensure virtual environment is activated and dependencies installed
```bash
source venv/bin/activate  # Linux/macOS
# or
venv\Scripts\activate.bat  # Windows

pip install -r requirements.txt
```

### Problem: "Can't connect to MySQL server"
**Solutions:**
1. Verify MySQL is running:
   ```bash
   # Linux
   sudo systemctl status mysql
   
   # macOS
   brew services list
   
   # Windows
   services.msc  # Look for MySQL80 or MariaDB
   ```

2. Check credentials in `.env`

3. Verify database and user exist:
   ```bash
   mysql -u expense_user -p
   # Try to login with password from .env
   ```

### Problem: "Encryption error" or "Invalid encryption key"
**Solution:** Regenerate encryption key
```python
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Copy output to `ENCRYPTION_KEY` in `.env`

### Problem: "Address already in use" (port 5000)
**Solution 1:** Use different port
```bash
# Modify app.py last line:
# app.run(debug=False, host='0.0.0.0', port=8000)
python app.py
```

**Solution 2:** Kill process using port
```bash
# Linux/macOS
sudo lsof -i :5000
sudo kill -9 <PID>

# Windows
netstat -ano | findstr :5000
taskkill /PID <PID> /F
```

### Problem: Database initialization fails
**Solution:** Check MySQL permissions
```bash
mysql -u root -p
SHOW DATABASES;
DROP DATABASE expense_management_db;  # If exists
# Then run init_db.py again
```

### Problem: Static files not loading (CSS/JS broken)
**Solution:** Clear browser cache
- Chrome: Ctrl+Shift+Delete
- Firefox: Ctrl+Shift+Delete
- Safari: Cmd+Shift+Delete
- Then reload page: Ctrl+Shift+R or Cmd+Shift+R

---

## Production Deployment

### Security Checklist
- [ ] Change all default credentials
- [ ] Generate new SECRET_KEY
- [ ] Generate new ENCRYPTION_KEY
- [ ] Set FLASK_ENV=production
- [ ] Set FLASK_DEBUG=0
- [ ] Enable HTTPS/TLS
- [ ] Use production WSGI server (Gunicorn, uWSGI)
- [ ] Set strong password policy
- [ ] Enable firewall rules
- [ ] Set up automated backups
- [ ] Configure log aggregation
- [ ] Enable intrusion detection

### Using Production WSGI Server (Gunicorn)

```bash
# Install Gunicorn
pip install gunicorn

# Run with Gunicorn (4 workers)
gunicorn -w 4 -b 0.0.0.0:5000 app:app

# With nginx reverse proxy
# Configure nginx to listen on port 80/443
# Forward requests to Gunicorn on 0.0.0.0:5000
```

### Production Hardening Bundle

For a production-ready baseline (target environment, Gunicorn config, Nginx reverse proxy, and load testing scripts),
see [PRODUCTION_HARDENING.md](PRODUCTION_HARDENING.md).

Quick start with the bundled configs:
```bash
# Copy the production env template
cp ops/production.env.example ops/production.env

# Start the production compose stack
docker compose -f docker-compose.prod.yml up -d

# Initialize the database
docker compose -f docker-compose.prod.yml exec web python init_db.py
```

---

## Getting Help

1. **Check the README.md** for detailed documentation
2. **Review logs** for error messages
3. **Check browser console** (F12) for JavaScript errors
4. **Verify database** is running and accessible
5. **Review application logs** in `logs/` directory

---

## Next Steps

After installation:

1. **Explore the application**
   - Dashboard
   - Create test expenses
   - Test different user roles

2. **Review security features**
   - Check audit logs (Admin only)
   - Test role-based access
   - View encryption in action

3. **Set up production deployment**
   - Use Docker for easy deployment
   - Configure HTTPS
   - Set up automated backups

4. **Customize as needed**
   - Add your organization's logo
   - Modify expense categories
   - Adjust security settings
   - Add additional fields

---

## Support

For issues or questions:
1. Review this guide
2. Check README.md
3. Review application logs
4. Verify all prerequisites are installed
5. Check database connectivity

---

**Version:** 1.0.0  
**Last Updated:** 2024
