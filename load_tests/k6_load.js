import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
    scenarios: {
        ramping_load: {
            executor: 'ramping-vus',
            startVUs: 0,
            stages: [
                { duration: '1m', target: 10 },
                { duration: '3m', target: 25 },
                { duration: '1m', target: 0 }
            ],
            gracefulRampDown: '30s'
        }
    },
    thresholds: {
        http_req_failed: ['rate<0.01'],
        http_req_duration: ['p(95)<1500']
    }
};

const BASE_URL = __ENV.BASE_URL || 'http://localhost:5000';
const USER_EMAIL = __ENV.K6_USER_EMAIL || '';
const USER_PASSWORD = __ENV.K6_USER_PASSWORD || '';

function extractCsrf(html) {
    const match = html.match(/name="csrf_token" value="([^"]+)"/);
    return match ? match[1] : '';
}

export default function () {
    const loginRes = http.get(`${BASE_URL}/login`);
    check(loginRes, {
        'login page ok': (r) => r.status === 200
    });

    const csrfToken = extractCsrf(loginRes.body || '');
    if (USER_EMAIL && USER_PASSWORD && csrfToken) {
        const payload = `csrf_token=${encodeURIComponent(csrfToken)}`
            + `&email=${encodeURIComponent(USER_EMAIL)}`
            + `&password=${encodeURIComponent(USER_PASSWORD)}`
            + '&remember=on';
        const res = http.post(`${BASE_URL}/login`, payload, {
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
        });
        check(res, {
            'login accepted': (r) => r.status === 200 || r.status === 302
        });
    }

    const dashRes = http.get(`${BASE_URL}/dashboard`, { redirects: 0 });
    check(dashRes, {
        'dashboard ok': (r) => r.status === 200 || r.status === 302
    });

    sleep(1);
}
