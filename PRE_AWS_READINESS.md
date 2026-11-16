# MediRoute – pre-AWS readiness notes

This package is a deployment-preparation baseline, not a security certification. Test it in a staging environment before production.

## Included hardening
- Flask-Limiter protects patient, driver and admin login POST requests (5 attempts per minute per client IP).
- Custom HTTP 429 template is registered before the development server starts.
- Local rate-limit storage defaults to `memory://`; production multi-instance deployments must set `RATELIMIT_STORAGE_URI` to a private Redis/ElastiCache endpoint. Do not expose Redis publicly.
- Authenticated sessions are permanent browser sessions with a 30-minute inactivity timeout by default; configurable from 5 to 720 minutes.
- Successful patient, driver and admin login renews the session and marks it permanent.
- Production startup rejects debug mode, insecure session cookies, root/blank database users and missing DB passwords.
- HSTS is emitted when secure cookies are enabled. Existing CSRF checks and security headers are retained.
- `/health` provides a minimal ALB health-check response without disclosing dependency details.
- Gunicorn listens on port 8000 on the EC2 private interface; the EC2 security group MUST allow port 8000 only from the ALB security group.
- `.gitignore` excludes `.env`, local virtual environments, caches and the database dump.

## Required before production
1. Create a dedicated least-privilege MySQL user; never use `root`. Store credentials in Secrets Manager and inject them into the process environment.
2. Set `APP_ENV=production`, `FLASK_DEBUG=false`, `COOKIE_SECURE=true`, `SESSION_TIMEOUT_MINUTES=30`, `TRUST_PROXY=true`, and a strong unique `FLASK_SECRET_KEY`.
3. Set `RATELIMIT_STORAGE_URI` to a private shared Redis URI when using multiple Gunicorn workers/EC2 instances. `memory://` is not distributed and resets on restart.
4. Keep EC2 in private subnets. Permit inbound TCP 8000 only from the ALB security group; permit RDS 3306 only from the EC2 security group. Do not expose SSH publicly; use Systems Manager.
5. Keep S3 private, enable Block Public Access, use bucket-owner-enforced object ownership, encryption and a least-privilege EC2 instance role. Consider malware scanning for uploaded files before operational use.
6. Configure ACM TLS on the ALB and redirect HTTP to HTTPS. Do not enable HSTS until HTTPS is working for the whole hostname/subdomain scope.
7. Review CloudWatch IAM permissions. The app does not create the CloudWatch log group by default. Pre-create it and grant the instance role only the required log-stream/event permissions; set `CLOUDWATCH_CREATE_LOG_GROUP=true` only if you intentionally grant create-group permission.
8. Run the SQL migrations against a backup/staging copy first. The root `medi_route.sql` dump is intentionally excluded from this package; it contains destructive `DROP TABLE` statements and must not be applied casually.
9. Perform functional tests for patient/driver/admin login, registration, emergency request creation/cancellation, assignment, status transitions, live location, attachments, logout, CSRF rejection, rate limiting, and session expiry.
10. Configure RDS automated backups, encryption, deletion protection, CloudWatch alarms, ALB access logs, and a tested restore procedure.

## Known items requiring a separate design decision
- Driver registration currently permits self-registration and does not include an administrator approval workflow. Before a public production launch, decide whether driver identity/licence verification and admin approval are required, then implement and test that workflow with a schema migration.
- The application uses client-side Flask sessions (signed cookies), not server-side session storage. Session data must remain non-sensitive; logout clears the browser cookie, but previously issued signed cookies are not centrally revoked until expiry/key rotation. For stronger revocation, adopt server-side sessions or a session-version check.
- Login throttling is IP-based. Behind the ALB, enable `TRUST_PROXY=true` only when the app is reachable solely from that ALB and the ALB is the single trusted proxy hop.
- No claim of complete security is made. Arrange an independent security review before handling real patient data.
