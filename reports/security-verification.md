# تقرير التحقق الأمني الحي

**التاريخ:** 2026-12-16T02:37:46.834721+00:00
**الهدف:** `http://localhost:8000/api/v1`
**النتيجة:** 20 ناجح / 0 فاشل

| الفحص | النتيجة | الدليل |
|---|---|---|
| API liveness | ✅ ناجح | `HTTP 200` |
| Security header x-content-type-options | ✅ ناجح | `nosniff` |
| Security header x-frame-options | ✅ ناجح | `DENY` |
| Security header referrer-policy | ✅ ناجح | `strict-origin-when-cross-origin` |
| Security header permissions-policy | ✅ ناجح | `camera=(), microphone=(), geolocation=(), payment=(), usb=()` |
| Security header content-security-policy | ✅ ناجح | `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'` |
| CORS rejects untrusted origin | ✅ ناجح | `allow-origin=none` |
| CSRF/origin guard blocks cross-site POST | ✅ ناجح | `HTTP 403` |
| Protected endpoint requires authentication | ✅ ناجح | `HTTP 401` |
| Admin login | ✅ ناجح | `HTTP 200` |
| Refresh cookie is HttpOnly+SameSite | ✅ ناجح | `soc_refresh=tZGxUHR7DDJfgIoUSO0433A9SPpf8-ceNutfl_cNz80; HttpOnly; Max-Age=28800; Path=/api/v1/auth; SameSite=strict, soc_csrf=tYnXVsvxiY8ZpXuLdG_XtGY0KvEmQbH6n` |
| CSRF cookie issued | ✅ ناجح | `soc_csrf present` |
| XSS payload accepted as data | ✅ ناجح | `HTTP 200` |
| SQLi probe does not 500 | ✅ ناجح | `HTTP 200` |
| Event responses are JSON | ✅ ناجح | `application/json` |
| Oversized request is rejected | ✅ ناجح | `HTTP 413` |
| Forgot-password does not enumerate users | ✅ ناجح | `HTTP 200` |
| Invalid reset token rejected | ✅ ناجح | `HTTP 422` |
| Login rate limiting triggers | ✅ ناجح | `statuses=[401, 401, 401, 401, 401, 401, 401, 401, 401, 401, 429, 429, 429, 429, 429]` |
| Rate-limited response carries Retry-After | ✅ ناجح | `36` |

> هذا التقرير يُثبت أن الضوابط المُعلنة تعمل في النسخة المفحوصة. لا يُغني عن مراجعة كود واختبار اختراق بشري.
