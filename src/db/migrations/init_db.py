"""Database initialization script for CIS SBOM Acquisition Tool.

This script creates all database tables and optionally seeds initial data.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.db.database import get_engine, init_database, Base
from src.db.models import VendorDB, SBOMRecordDB, VulnMatchDB, AuditLogDB


def main():
    """Initialize database: create all tables."""
    print("Initializing database...")

    engine = get_engine()
    print(f"Database engine: {engine.url}")

    print("Creating tables...")
    init_database(engine)
    print("Tables created successfully!")

    print("\nRegistered tables:")
    for table in Base.metadata.tables:
        print(f"  - {table}")

    print("\nDatabase initialization complete.")


if __name__ == "__main__":
    main()