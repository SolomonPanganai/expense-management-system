#!/bin/bash

# Expense Management System - Setup Script
# This script automates the installation and configuration process

set -e

echo "================================================"
echo "Expense Management System - Setup Script"
echo "================================================"
echo ""

# Color codes for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Check Python version
echo -e "${BLUE}[1/6] Checking Python version...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}Python 3 is not installed. Please install Python 3.8 or higher.${NC}"
    exit 1
fi
python_version=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${GREEN}✓ Python $python_version found${NC}"
echo ""

# Check pip
echo -e "${BLUE}[2/6] Checking pip...${NC}"
if ! command -v pip3 &> /dev/null; then
    echo -e "${RED}pip3 is not installed. Please install pip.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ pip found${NC}"
echo ""

# Check MySQL
echo -e "${BLUE}[3/6] Checking MySQL/MariaDB...${NC}"
if command -v mysql &> /dev/null; then
    echo -e "${GREEN}✓ MySQL client found${NC}"
else
    echo -e "${YELLOW}⚠ MySQL client not found. Install with: sudo apt-get install default-mysql-client${NC}"
fi
echo ""

# Create virtual environment
echo -e "${BLUE}[4/6] Creating Python virtual environment...${NC}"
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo -e "${GREEN}✓ Virtual environment created${NC}"
else
    echo -e "${YELLOW}✓ Virtual environment already exists${NC}"
fi

# Activate virtual environment
source venv/bin/activate
echo ""

# Install dependencies
echo -e "${BLUE}[5/6] Installing Python dependencies...${NC}"
pip install -q -r requirements.txt
echo -e "${GREEN}✓ Dependencies installed${NC}"
echo ""

# Create .env file
echo -e "${BLUE}[6/6] Creating environment configuration...${NC}"
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo -e "${YELLOW}⚠ .env file created from template${NC}"
    echo -e "${YELLOW}⚠ IMPORTANT: Edit .env and update the following:${NC}"
    echo -e "${YELLOW}   - MYSQL_HOST${NC}"
    echo -e "${YELLOW}   - MYSQL_USER${NC}"
    echo -e "${YELLOW}   - MYSQL_PASSWORD${NC}"
    echo -e "${YELLOW}   - MYSQL_DB${NC}"
    echo -e "${YELLOW}   - SECRET_KEY (change to random value)${NC}"
    echo -e "${YELLOW}   - ENCRYPTION_KEY (32 characters)${NC}"
else
    echo -e "${GREEN}✓ .env file already exists${NC}"
fi
echo ""

# Create logs directory
mkdir -p logs
echo -e "${GREEN}✓ Logs directory created${NC}"
echo ""

echo "================================================"
echo -e "${GREEN}Setup completed successfully!${NC}"
echo "================================================"
echo ""
echo "Next steps:"
echo ""
echo "1. Configure database settings:"
echo -e "   ${YELLOW}nano .env${NC}"
echo ""
echo "2. Create MySQL database and user:"
echo -e "   ${YELLOW}mysql -u root -p${NC}"
echo -e "   ${YELLOW}CREATE DATABASE expense_management_db;${NC}"
echo -e "   ${YELLOW}CREATE USER 'expense_user'@'localhost' IDENTIFIED BY 'secure_password';${NC}"
echo -e "   ${YELLOW}GRANT ALL PRIVILEGES ON expense_management_db.* TO 'expense_user'@'localhost';${NC}"
echo -e "   ${YELLOW}FLUSH PRIVILEGES;${NC}"
echo ""
echo "3. Initialize the database:"
echo -e "   ${YELLOW}python init_db.py${NC}"
echo ""
echo "4. Run the application:"
echo -e "   ${YELLOW}python app.py${NC}"
echo ""
echo "5. Access the application:"
echo -e "   ${YELLOW}http://localhost:5000${NC}"
echo ""
echo "Test accounts (passwords in README.md):"
echo -e "   ${YELLOW}Administrator: solomonmupona0@gmail.com / Admin@123${NC}"
echo -e "   ${YELLOW}Line manager:  solomon.mupona@students.uz.ac.zw / Manager@123${NC}"
echo -e "   ${YELLOW}Finance mgr:   doesntmatter.chigubu@students.uz.ac.zw / Finance@123${NC}"
echo -e "   ${YELLOW}Employee:      clayton.john@students.uz.ac.zw / Employee@123${NC}"
echo ""
echo "Reset DB: python init_db.py"
echo ""
