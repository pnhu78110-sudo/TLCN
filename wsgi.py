"""Production WSGI entry point; use it with Waitress behind a reverse proxy."""

from app import app as application

# Keep ``wsgi:app`` as the deployment target while avoiding an ambiguous import.
app = application

