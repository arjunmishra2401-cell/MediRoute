#!/bin/bash
set -euo pipefail
cd /opt/mediroute
source .venv/bin/activate
export APP_ENV=production
export FLASK_DEBUG=false
export COOKIE_SECURE=true
export TRUST_PROXY=true
exec gunicorn --workers 2 --threads 4 --bind 0.0.0.0:8000 --timeout 60 --graceful-timeout 30 --access-logfile - --error-logfile - wsgi:app
