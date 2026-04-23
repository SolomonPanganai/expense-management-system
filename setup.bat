@echo off
REM Expense Management System - Windows Setup Script

setlocal enabledelayedexpansion

echo.
echo ================================================
echo Expense Management System - Setup Script
echo ================================================
echo.

REM Check Python
echo Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python 3.8 or higher from https://www.python.org
    pause
    exit /b 1
)
for /f "tokens=2" %%i in ('python --version 2^>^&1') do set PYTHON_VERSION=%%i
echo [OK] Python %PYTHON_VERSION% found
echo.

REM Check pip
echo Checking pip...
pip --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: pip is not installed
    pause
    exit /b 1
)
echo [OK] pip found
echo.

REM Create virtual environment
echo Creating virtual environment...
if exist venv (
    echo [OK] Virtual environment already exists
) else (
    python -m venv venv
    if errorlevel 1 (
        echo ERROR: Failed to create virtual environment
        pause
        exit /b 1
    )
    echo [OK] Virtual environment created
)
echo.

REM Activate virtual environment
echo Activating virtual environment...
call venv\Scripts\activate.bat
if errorlevel 1 (
    echo ERROR: Failed to activate virtual environment
    pause
    exit /b 1
)
echo [OK] Virtual environment activated
echo.

REM Install dependencies
echo Installing Python dependencies...
pip install -q -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)
echo [OK] Dependencies installed
echo.

REM Create .env file
echo Creating environment configuration...
if exist .env (
    echo [OK] .env file already exists
) else (
    copy .env.example .env
    echo [WARNING] .env file created from template
    echo [WARNING] IMPORTANT: Edit .env and update the following:
    echo    - MYSQL_HOST
    echo    - MYSQL_USER
    echo    - MYSQL_PASSWORD
    echo    - MYSQL_DB
    echo    - SECRET_KEY
    echo    - ENCRYPTION_KEY
)
echo.

REM Create logs directory
if not exist logs (
    mkdir logs
    echo [OK] Logs directory created
) else (
    echo [OK] Logs directory exists
)
echo.

echo ================================================
echo Setup completed successfully!
echo ================================================
echo.
echo Next steps:
echo.
echo 1. Configure database settings:
echo    notepad .env
echo.
echo 2. Create MySQL database and user:
echo    mysql -u root -p
echo    ^> CREATE DATABASE expense_management_db;
echo    ^> CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';
echo    ^> GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';
echo    ^> FLUSH PRIVILEGES;
echo.
echo 3. Initialize the database:
echo    python init_db.py
echo.
echo 4. Run the application:
echo    python app.py
echo.
echo 5. Access the application:
echo    http://localhost:5000
echo.
echo Default credentials:
echo    Email: admin@expenses.local
echo    Password: Admin@123
echo.
echo WARNING: Change the admin password immediately after login!
echo.
pause
