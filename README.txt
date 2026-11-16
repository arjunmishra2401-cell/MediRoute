MEDIROUTE — UPDATED PROJECT PACKAGE
===================================

This package is based on the uploaded Flask + MySQL MediRoute application and
its supplied `medi_route` database export. Existing registration/login,
patient/driver dashboards, emergency requests, nearby ambulance map, GPS updates,
nearest-driver dispatch and accept/reject workflow have been retained.

FEATURES INCLUDED / COMPLETED IN THIS PACKAGE
---------------------------------------------
1. Existing patient and driver authentication (Werkzeug password hashes).
2. Driver Go Online/Go Offline and browser GPS location updates.
3. Patient live map of recently online ambulances (5-second refresh).
4. Nearest available ambulance selection and driver accept/reject workflow.
5. Driver can update accepted request through On the Way, Arrived, Completed.
6. Completion releases the ambulance and driver for another request.
7. Patient My Requests page refreshes status and displays the accepted ambulance
   on a live Leaflet/OpenStreetMap map; includes driver name, vehicle and Call Driver.
8. Driver assignment card includes a Google Maps navigation link to the pickup.
9. Optional JPG/JPEG/PNG/PDF emergency attachment upload to a private S3 bucket;
   the patient and the driver assigned to the active request can retrieve it
   through separate, short-lived (five-minute) presigned URLs. The driver route
   verifies the logged-in driver's assignment and never exposes the S3 object key.
10. Optional CloudWatch application logging. RDS is supported by standard DB_*
    environment variables (set DB_HOST to the RDS endpoint).

IMPORTANT
---------
This is an academic prototype, not a real emergency dispatch service. It does
not guarantee ambulance availability, route accuracy, response times, or
background driver tracking. For real emergencies, contact local emergency
services. Driver browser must remain open and location permission enabled.

LOCAL WINDOWS + WAMP SETUP
--------------------------
1. Keep a backup of your current MediRoute folder and export your database first.
2. Extract this ZIP into a NEW folder, e.g. C:\MediRoute_Updated.
3. Start WAMP and ensure MySQL/MariaDB is running.
4. The full database export is intentionally NOT included in this deployment
   package because it contains destructive DROP TABLE statements and may contain
   local records. Use your separately backed-up local database export only when
   creating a fresh disposable test database. Never import it over production.
5. For an existing database, first back it up, then run
   `database/production_features.sql` in phpMyAdmin. This converts transactional
   tables to InnoDB and adds the optional attachment key. The uploaded schema
   already includes the driver, ambulance, location and assignment tables.
6. Open Command Prompt in the project folder:
      py -m venv .venv
      .venv\Scripts\activate
      py -m pip install -r requirements.txt
7. Set environment variables (CMD example):
      set FLASK_SECRET_KEY=replace-with-a-long-random-secret
      set DB_HOST=localhost
      set DB_PORT=3306
      set DB_USER=root
      set DB_PASSWORD=
      set DB_NAME=medi_route
      set FLASK_DEBUG=false
      py app.py
   PowerShell example:
      $env:FLASK_SECRET_KEY = "replace-with-a-long-random-secret"
      $env:DB_HOST = "localhost"
      $env:DB_PORT = "3306"
      $env:DB_USER = "root"
      $env:DB_PASSWORD = ""
      $env:DB_NAME = "medi_route"
      $env:FLASK_DEBUG = "false"
      py app.py
8. Open http://127.0.0.1:5000/.
9. Register a patient at /register. Register a driver at /driver/register and
   provide a unique vehicle number. Log in at /driver/login.
10. Driver clicks Go Online & Share Location and allows GPS. Keep that page open.
11. Patient opens live map or submits an emergency request with GPS coordinates.
12. Driver accepts the assignment. Update status in order: On the Way, Arrived,
    Completed. Patient can view progress in My Requests and call the driver.

AWS DEPLOYMENT PREPARATION (EC2 + RDS + S3 + ALB + CLOUDWATCH)
---------------------------------------------------------------
Read PRE_AWS_READINESS.md before provisioning resources. The app is prepared
for an ALB in public subnets forwarding to Gunicorn on private EC2 instances.
The included systemd service binds port 8000 on the EC2 network interface; the
EC2 security group MUST permit port 8000 only from the ALB security group.
Do not expose port 8000 or SSH publicly. Use Systems Manager for administration.

Production environment requirements:
- APP_ENV=production, FLASK_DEBUG=false, COOKIE_SECURE=true
- TRUST_PROXY=true (only when EC2 is reachable exclusively through the ALB)
- RATELIMIT_STORAGE_URI must point to private shared Redis/ElastiCache; memory://
  is local-only and the app intentionally refuses it in production.
- DB_HOST must be the private RDS endpoint. DB_USER must be a dedicated non-root
  user and DB_PASSWORD must come from Secrets Manager or another protected source.
- Set a strong unique FLASK_SECRET_KEY and SESSION_TIMEOUT_MINUTES (default 30).
- Set S3_BUCKET only after creating a private bucket and assigning a least-privilege
  EC2 instance role. Never add AWS access keys to source code or .env.
- Pre-create the CloudWatch log group. Set CLOUDWATCH_LOG_GROUP and grant only
  the necessary log-stream/event permissions. Log-group creation is disabled by
  default.

The included deploy/mediroute.service and deploy/run_gunicorn.sh use Gunicorn on
0.0.0.0:8000 for ALB access. Security groups, not the bind address, provide the
network boundary. Configure ACM TLS on the ALB and redirect HTTP to HTTPS. The
app emits HSTS when COOKIE_SECURE=true. Follow PRE_AWS_READINESS.md for the
remaining VPC, RDS, S3, IAM, monitoring, backup and test requirements.

DOMAIN / GPS NOTES
------------------
Browser geolocation works on localhost and secure HTTPS origins. For production,
serve the app over HTTPS. Location updates are sent while the driver's dashboard
is open; mobile browser background execution is not guaranteed. Distance on the
nearby map is straight-line distance, not road distance or ETA.

SECURITY / OPERATIONS
--------------------
- Never commit .env, passwords, Flask secret, AWS access keys, or real patient data.
- Use EC2 instance roles for AWS permissions.
- Keep S3 private; attachment links expire after five minutes.
- Restrict RDS to the EC2 security group and take database backups.
- This package does not implement SMS/OTP, emergency operator monitoring, or
  production-grade dispatch guarantees. Test with dummy records only.


MediRoute feature update - 09 Nov 2026

Added in this update:
1. Nearby Hospitals page and API. It reads hospitals with coordinates from the existing hospitals table, calculates straight-line distance, sorts nearest first, and plots results on Leaflet/OpenStreetMap.
2. Rough ambulance ETA in the patient live-tracking API and My Requests page. ETA uses straight-line distance and an assumed average speed of 25 km/h plus 3 minutes. It is not a road-routing ETA.
3. Patient in-app notifications when a driver accepts an assignment and when an assignment status changes.
4. Patient cancellation for requests still in requested/assigned state. Once a driver accepts, cancellation is blocked in this prototype.
5. Driver completed-trip history page.

Database:
- Run database/feature_additions.sql once after backing up medi_route.
- Hospital discovery only displays hospitals that already have latitude/longitude and status other than closed.
- notifications and hospitals are converted to InnoDB by the migration.
- Existing hospital records may need coordinates populated manually.

Important limitations:
- This is an academic prototype, not a real emergency dispatch service.
- ETA is approximate and does not use traffic or road networks.
- Admin authentication and the protected analytics dashboard are included in the current project version.
- S3 uploads still require an actual S3 bucket name in S3_BUCKET and suitable IAM permissions. This update does not create AWS resources.
- CloudWatch logging remains optional and requires CLOUDWATCH_LOG_GROUP plus watchtower.
- Run local tests with a backup database before deployment. Python syntax compilation passed; live MySQL/AWS/browser end-to-end testing has not been performed in this environment.


OPENSTREETMAP HOSPITAL DISCOVERY (NOV 09 UPDATE)
------------------------------------------------
The Nearby Hospitals page now requests the patient's browser location and searches OpenStreetMap through the Overpass API for mapped hospital features within 5, 10, or 20 km. It merges those results with hospitals registered in MediRoute's MySQL `hospitals` table, sorts by straight-line distance, and shows map markers, address/contact details when mapped, and directions links. Results are cached in-process for 10 minutes to reduce repeat requests.

Run `database/feature_additions.sql` once (after a database backup) to add the preferred-hospital fields and supporting indexes. The existing `hospitals` table remains available for manually registered records. Existing local hospital records require valid latitude/longitude to appear.

OpenStreetMap data may be incomplete or outdated. Phone numbers are shown only when present in map tags. Do not interpret a listing as proof of 24-hour service, emergency department, beds, doctors, or current capacity. Verify by calling the facility. The map must display OpenStreetMap attribution. Public Overpass servers are best-effort community services and may rate-limit or become temporarily unavailable. The API now tries four independent Overpass instances, retries each once, and then falls back to locally registered hospitals. If every public instance is unavailable, ensure the hospitals table contains verified facilities with latitude/longitude; records without coordinates cannot appear.

The feature uses Python standard-library HTTP utilities and does not require an additional pip package.

HOSPITAL COORDINATION
---------------------
A patient can select a hospital card as the preferred destination for their latest active emergency request. MediRoute saves the hospital name/address/coordinates/source on that request and creates an in-app notification for the assigned driver when a driver is already linked. The patient can see the preferred hospital and open directions from My Requests. This records a preference only; the patient/driver must confirm the destination directly. It does not send a clinical referral or confirm that the hospital has accepted the patient.

IMPORTANT RUNNING NOTE
---------------------
Extract the ZIP to a normal folder before starting the app. Open the extracted project folder in VS Code (the folder containing app.py, templates/, and static/). Do not run app.py from inside the ZIP preview or a temporary archive folder; Flask resolves templates relative to its application root.


FEATURE UPGRADE — NOVEMBER 11, 2026
===================================

This update extends the supplied MediRoute ZIP without replacing the existing
patient/driver flows, OpenStreetMap hospital discovery, ambulance assignment,
tracking, notifications, cancellation or trip history.

New features:
1. Emergency priority (Critical / High / Normal) on the request form.
   This is a user-selected urgency label, not clinical triage.
2. Optional emergency contact name and phone on each request.
3. Emergency activity timeline. Events are recorded for request creation,
   ambulance assignment, driver acceptance/rejection, lifecycle status changes,
   and patient cancellation. The patient can view the timeline in My Requests.
   Events are recorded from the time this migration and code are installed;
   historical events are not reconstructed.
4. Admin login at /admin/login and a protected analytics dashboard at
   /admin/dashboard. Dashboard shows patient/driver/ambulance/request counts
   and recent requests. There is no public admin registration.
5. Driver performance summary on the driver dashboard and a protected
   /api/driver/performance endpoint.
6. Driver assignment API now includes the emergency priority and optional
   emergency contact details for dispatch context.

DATABASE UPGRADE
----------------
1. Export/backup your existing medi_route database in phpMyAdmin first.
2. Select medi_route, open the SQL tab, and run:
       database/feature_upgrade.sql
3. This migration converts the operational tables to InnoDB, adds priority and
   emergency contact columns, ensures the preferred-hospital columns exist,
   creates emergency_events, and adds supporting indexes. It is designed to be
   re-runnable on MySQL 8.
4. Do not import medi_route.sql over your existing database: it contains
   DROP TABLE statements and is intended only for a fresh test database.
5. Restart Flask after the migration.

ADMIN ACCOUNT
-------------
Promote an existing account only if you control it and know its password:
    UPDATE users SET role='admin' WHERE email='your-email@example.com';
Then sign in at /admin/login using that account's existing password.
Do not expose admin registration or share administrator credentials.

IMPORTANT
---------
- The emergency priority is only a user-entered flag. It does not perform
  medical diagnosis or automatically override dispatch decisions.
- Emergency contact information is sensitive; use dummy data for demos and
  restrict access to trusted staff/drivers only.
- Admin analytics are operational counts, not proof of real-time service
  availability.
- New SQL and Python/template syntax checks passed in the build environment.
  Live MySQL, browser, AWS and Overpass end-to-end tests were not performed.


ADMIN HOSPITAL MANAGEMENT (NOV 11 UPDATE)
-----------------------------------------
Administrators can open /admin/hospitals from the Admin Dashboard to add a hospital,
update its availability status (available, busy, closed), and remove a record. The
page uses the existing hospitals table; no additional database migration is needed
when the supplied hospitals table is present. The admin user id is stored in the
existing hospitals.user_id field for records created from this page.

Enter both latitude and longitude to make a registered hospital eligible for the
Nearby Hospitals map fallback. Coordinates must be verified; the application checks
valid numeric ranges but does not independently verify the facility or location.
Closed hospitals are excluded from patient nearby-hospital results. This is a
prototype directory, not a verification of live hospital capacity or services.


SECURITY HARDENING UPDATE — NOVEMBER 14, 2026
--------------------------------------------
This update applies several defensive improvements before deployment:

1. CSRF protection now validates every POST request using a random per-session token.
   HTML forms include hidden tokens; driver AJAX requests and dynamically generated
   hospital/assignment forms send the token as well. Refresh a page if a session expires.
2. Emergency attachments are checked for their actual JPG/JPEG, PNG, or PDF file
   signature and 5 MB size limit before the emergency request is written to MySQL.
   A UUID-based S3 object name prevents same-second filename collisions.
3. Driver online updates now require a real JSON boolean for `is_online`; the string
   `"false"` can no longer accidentally be treated as true. A busy ambulance is not
   reset to available when its driver sends a location update.
4. Standard browser security headers are added, and authenticated pages are marked
   private/no-store to reduce sensitive information remaining in browser caches.
5. Local `.env` files are loaded using python-dotenv. Copy `.env.example` to `.env`,
   set a strong unique FLASK_SECRET_KEY, and install the updated requirements.

LOCAL SETUP
-----------
- Copy `.env.example` to `.env` and set DB credentials and a strong random secret.
- Install dependencies: `pip install -r requirements.txt`.
- Keep `.env` out of Git and never place real patient details in demo data.
- Set COOKIE_SECURE=true only after HTTPS is configured; use false for localhost.

VALIDATION STATUS
-----------------
Python syntax compilation passed for app.py and wsgi.py. A runtime Flask/MySQL/S3
end-to-end test could not be run in the build environment because the application
dependencies and a project database/AWS account were not available. Test all workflows
with a backup database and dummy data before deploying.

REMAINING LIMITATIONS TO ADDRESS BEFORE REAL-WORLD USE
------------------------------------------------------
- Dispatch selection is not a certified, concurrency-safe emergency dispatch system.
  A production dispatch backend needs transactional row locking/atomic claiming,
  retry queues, monitoring, and operator override.
- Login endpoints do not yet have rate limiting or account lockout controls.
- Hospital listings from OpenStreetMap are unverified; call facilities to verify
  emergency services and capacity.
- ETA and nearest selection use straight-line distance, not road routing or traffic.
- Browser GPS requires the driver dashboard to remain open; background tracking is
  not guaranteed on mobile devices.
- This remains an academic prototype and must not replace 108/112 or local emergency
  services.

Patient cancellation behavior
-----------------------------
Patients may cancel a request while its status is requested, assigned, or accepted.
Once the driver marks the request as on_the_way, arrived, or completed, cancellation
is blocked to avoid silently stopping an ambulance that has begun responding.

When a cancellable request has an active driver assignment, MediRoute closes that
assignment, removes it from the driver's active dashboard and patient tracking,
notifies the driver, and releases the ambulance/driver only when no other active
assignment requires them. No database migration is required for this behavior.
