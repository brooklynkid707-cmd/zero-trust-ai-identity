"""WSGI entry point.

    gunicorn --bind 0.0.0.0:8000 --workers 1 --threads 8 wsgi:app

Run one worker: broker rate limits, approvals and the event buffer live in
process memory. Scale out by moving them to Redis (see docs/architecture.md).
"""

import logging

from icp.app import create_app

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)
