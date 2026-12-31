# Changelog

## 0.1.1

- Update both upstream Securo images to 0.30.0.
- Back up the entire app before updating: Securo applies migrations 176–183.
- Securo workspace backups created with 0.30.0 cannot be restored on 0.29.0 or older.

## 0.1.0

- Initial experimental Home Assistant OS app based on Securo 0.29.0 images.
- Nginx HTTPS with configurable PEM certificate/key from read-only `/ssl`.
- Bundled PostgreSQL 17/pgvector, Redis and Celery; persistent data and cold backups.
- amd64/aarch64 builds, Russian/English settings and automated tests.