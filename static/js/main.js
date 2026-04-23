/**
 * Expense Management System - JavaScript Utilities
 * Security and Privacy by Design Implementation
 */

const THEME_STORAGE_KEY = 'expenseflow.theme.mode';
const THEME_CHANGE_EVENT = 'expenseflow:themechange';

function normalizeThemeMode(mode) {
    return mode === 'light' ? 'light' : 'dark';
}

function getSavedThemeMode() {
    try {
        return normalizeThemeMode(localStorage.getItem(THEME_STORAGE_KEY));
    } catch (error) {
        return 'dark';
    }
}

function persistThemeMode(mode) {
    try {
        localStorage.setItem(THEME_STORAGE_KEY, normalizeThemeMode(mode));
    } catch (error) {
        // Ignore storage errors and continue using in-memory theme mode.
    }
}

function shouldManageDashboardThemeClasses(bodyElement) {
    if (!bodyElement) {
        return false;
    }
    if (!bodyElement.classList.contains('app-layout') || bodyElement.classList.contains('auth-layout')) {
        return false;
    }
    return Boolean(document.querySelector('.shell.has-sidebar'));
}

function applyThemeMode(mode, options = {}) {
    const resolvedMode = normalizeThemeMode(mode);
    const isLightMode = resolvedMode === 'light';
    const htmlElement = document.documentElement;
    const bodyElement = document.body;

    htmlElement.classList.toggle('theme-light', isLightMode);
    htmlElement.setAttribute('data-theme', resolvedMode);

    if (bodyElement) {
        bodyElement.classList.toggle('theme-light', isLightMode);
        bodyElement.setAttribute('data-theme', resolvedMode);

        if (shouldManageDashboardThemeClasses(bodyElement)) {
            bodyElement.classList.toggle('dashboard-theme', !isLightMode);
            // Keep admin-dash-mode so layout structure (sidebar/nav spacing) stays consistent.
            if (!bodyElement.classList.contains('admin-dash-mode')) {
                bodyElement.classList.add('admin-dash-mode');
            }
        }
    }

    if (options.persist !== false) {
        persistThemeMode(resolvedMode);
    }

    document.dispatchEvent(new CustomEvent(THEME_CHANGE_EVENT, {
        detail: { theme: resolvedMode }
    }));

    return resolvedMode;
}

function syncThemeControls(mode) {
    const resolvedMode = normalizeThemeMode(mode);
    const isLightMode = resolvedMode === 'light';

    document.querySelectorAll('[data-theme-toggle]').forEach((toggle) => {
        toggle.checked = isLightMode;
        toggle.setAttribute('aria-checked', String(isLightMode));
    });

    document.querySelectorAll('[data-theme-state]').forEach((stateLabel) => {
        stateLabel.textContent = isLightMode ? 'Current mode: Light' : 'Current mode: Dark';
    });
}

function initializeThemeControls() {
    const toggles = document.querySelectorAll('[data-theme-toggle]');
    if (!toggles.length) {
        return;
    }

    toggles.forEach((toggle) => {
        toggle.addEventListener('change', function () {
            const nextMode = this.checked ? 'light' : 'dark';
            const appliedMode = applyThemeMode(nextMode, { persist: true });
            syncThemeControls(appliedMode);
        });
    });
}

document.addEventListener('DOMContentLoaded', function() {
    const activeTheme = applyThemeMode(getSavedThemeMode(), { persist: false });
    syncThemeControls(activeTheme);
    initializeThemeControls();

    // Initialize tooltips (Bootstrap 5)
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'))
    const tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl)
    })
    
    // Initialize popovers
    const popoverTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="popover"]'))
    const popoverList = popoverTriggerList.map(function (popoverTriggerEl) {
        return new bootstrap.Popover(popoverTriggerEl)
    })
});

document.addEventListener(THEME_CHANGE_EVENT, function(event) {
    if (!event || !event.detail || !event.detail.theme) {
        return;
    }
    syncThemeControls(event.detail.theme);
});

// Utility function to show toast notifications
function showToast(message, type = 'info') {
    const alertClass = type === 'success' ? 'alert-success' : 
                       type === 'error' ? 'alert-danger' :
                       type === 'warning' ? 'alert-warning' : 'alert-info';
    
    const html = `
        <div class="alert ${alertClass} alert-dismissible fade show" role="alert">
            ${message}
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        </div>
    `;
    
    // Create a container if not exists
    let container = document.getElementById('toast-container');
    if (!container) {
        container = document.createElement('div');
        container.id = 'toast-container';
        container.style.position = 'fixed';
        container.style.top = '20px';
        container.style.right = '20px';
        container.style.zIndex = '9999';
        container.style.width = '400px';
        document.body.appendChild(container);
    }
    
    const toast = document.createElement('div');
    toast.innerHTML = html;
    container.appendChild(toast);
    
    // Auto dismiss after 5 seconds
    setTimeout(() => {
        toast.querySelector('.btn-close').click();
    }, 5000);
}

// Format currency
function formatCurrency(amount) {
    return new Intl.NumberFormat('en-US', {
        style: 'currency',
        currency: 'USD'
    }).format(amount);
}

// Format date
function formatDate(dateString) {
    const options = { year: 'numeric', month: 'short', day: 'numeric' };
    return new Date(dateString).toLocaleDateString('en-US', options);
}

// Confirm delete action
function confirmDelete(action) {
    return confirm(`Are you sure you want to ${action}? This action cannot be undone.`);
}

// Copy to clipboard
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard!', 'success');
    }).catch(() => {
        showToast('Failed to copy', 'error');
    });
}

// Validate email
function validateEmail(email) {
    const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return re.test(email);
}

// Validate phone number
function validatePhone(phone) {
    const re = /^[\d\s\-\+\(\)]{10,}$/;
    return re.test(phone);
}

// Format phone number
function formatPhone(phone) {
    const cleaned = phone.replace(/\D/g, '');
    if (cleaned.length === 10) {
        return `(${cleaned.slice(0, 3)}) ${cleaned.slice(3, 6)}-${cleaned.slice(6)}`;
    }
    return phone;
}

// Session warning before timeout
let sessionWarningShown = false;

function showSessionWarning() {
    if (!sessionWarningShown) {
        sessionWarningShown = true;
        const alert = document.createElement('div');
        alert.className = 'alert alert-warning alert-dismissible fade show';
        alert.innerHTML = `
            <i class="fas fa-exclamation-triangle"></i>
            <strong>Session Timeout Warning!</strong> Your session will expire in 5 minutes due to inactivity.
            <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        `;
        
        const container = document.querySelector('.container-fluid');
        if (container) {
            container.insertBefore(alert, container.firstChild);
        }
    }
}

// Setup session timeout (25 minutes warning, 30 minutes actual timeout)
setTimeout(showSessionWarning, 25 * 60 * 1000);
setTimeout(() => {
    window.location.href = '/logout';
}, 30 * 60 * 1000);

// Export data to CSV
function exportToCSV(data, filename = 'export.csv') {
    let csv = [];
    
    // Headers
    if (data.length > 0) {
        csv.push(Object.keys(data[0]).join(','));
    }
    
    // Data rows
    data.forEach(row => {
        csv.push(Object.values(row).join(','));
    });
    
    // Create blob and download
    const blob = new Blob([csv.join('\n')], { type: 'text/csv' });
    const url = window.URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    window.URL.revokeObjectURL(url);
    document.body.removeChild(a);
}

// Print page
function printPage() {
    window.print();
}

// Smooth scroll
document.querySelectorAll('a[href^="#"]').forEach(anchor => {
    anchor.addEventListener('click', function (e) {
        e.preventDefault();
        const target = document.querySelector(this.getAttribute('href'));
        if (target) {
            target.scrollIntoView({
                behavior: 'smooth',
                block: 'start'
            });
        }
    });
});

// Add loading state to forms
document.querySelectorAll('form').forEach(form => {
    form.addEventListener('submit', function() {
        const buttons = this.querySelectorAll('button[type="submit"]');
        buttons.forEach(btn => {
            btn.disabled = true;
            btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2"></span>Processing...';
        });
    });
});

// Keyboard shortcuts
document.addEventListener('keydown', function(event) {
    // Alt + H = Go to home/dashboard
    if (event.altKey && event.key === 'h') {
        const link = document.querySelector('a[href*="dashboard"]');
        if (link) window.location.href = link.href;
    }
    
    // Alt + L = Logout
    if (event.altKey && event.key === 'l') {
        if (confirm('Do you want to logout?')) {
            window.location.href = '/logout';
        }
    }
});

// Prevent accidental form submissions
let unsavedChanges = false;

document.querySelectorAll('form input, form textarea, form select').forEach(field => {
    field.addEventListener('change', function() {
        unsavedChanges = true;
    });
});

window.addEventListener('beforeunload', function(e) {
    if (unsavedChanges) {
        e.preventDefault();
        e.returnValue = '';
        return '';
    }
});

// Clear unsaved changes flag on form submission
document.querySelectorAll('form').forEach(form => {
    form.addEventListener('submit', function() {
        unsavedChanges = false;
    });
});

// Log page performance
if (window.performance && window.performance.timing) {
    window.addEventListener('load', function() {
        const perfData = window.performance.timing;
        const pageLoadTime = perfData.loadEventEnd - perfData.navigationStart;
        console.log('Page Load Time:', pageLoadTime, 'ms');
    });
}
