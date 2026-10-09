"""
Development seed: schema, demo users and dataset assets.

Usage (from the backend directory):

    py -m app.db.seed                # schema + demo users + dataset assets
    py -m app.db.seed --scenarios    # also run the ten demo scenarios
    py -m app.db.seed --skip-schema  # only add missing data

Demo credentials (also shown on the login page):

    admin    / AdminPass123    (admin)
    analyst  / AnalystPass123  (analyst)
    viewer   / ViewerPass123   (viewer)

The schema is created with Alembic (`upgrade head`) so the migration history
stays authoritative; every step is idempotent and safe to re-run.
"""

import argparse
from pathlib import Path
from typing import Any, Dict, List, Tuple

import structlog
from alembic import command
from alembic.config import Config

from app.db.database import SessionLocal
from app.schemas.auth import UserCreate
from app.services import asset_service, auth_service, scenario_service

BACKEND_DIR = Path(__file__).resolve().parents[2]

DEMO_USERS: List[Tuple[str, str, str]] = [
    ("admin", "AdminPass123", "admin"),
    ("analyst", "AnalystPass123", "analyst"),
    ("viewer", "ViewerPass123", "viewer"),
]

logger = structlog.get_logger("db.seed")


def upgrade_schema() -> None:
    config = Config(str(BACKEND_DIR / "alembic.ini"))
    config.set_main_option(
        "script_location", str(BACKEND_DIR / "alembic")
    )
    command.upgrade(config, "head")
    logger.info("schema_upgraded")


def seed_users(db) -> Dict[str, Any]:
    created, existing = [], []
    for username, password, role in DEMO_USERS:
        if auth_service.get_user_by_username(db, username) is not None:
            existing.append(username)
            continue
        try:
            auth_service.create_user(
                db,
                UserCreate(
                    username=username,
                    email=f"{username}@example.com",
                    password=password,
                    role=role,
                ),
            )
        except (auth_service.DuplicateUsernameError,
                auth_service.DuplicateEmailError):
            existing.append(username)
            continue
        created.append(username)
    return {"created": created, "existing": existing}


def seed_assets(db) -> Dict[str, Any]:
    return scenario_service.ensure_demo_assets(db)


def seed_scenarios(db) -> Dict[str, Any]:
    analyst = auth_service.get_user_by_username(db, "analyst")
    if analyst is None:
        raise RuntimeError("Seed the demo users before running scenarios.")

    ran, skipped = [], []
    for summary in scenario_service.list_scenarios():
        sid = summary["scenario_id"]
        try:
            scenario_service.run_scenario(
                db, sid, user_id=analyst.id
            )
            ran.append(sid)
        except ValueError:
            skipped.append(sid)
    return {"ran": ran, "skipped": skipped}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--skip-schema",
        action="store_true",
        help="Do not run Alembic; only seed data into the existing schema.",
    )
    parser.add_argument(
        "--scenarios",
        action="store_true",
        help="Also execute the ten demonstration scenarios end to end.",
    )
    args = parser.parse_args()

    if not args.skip_schema:
        upgrade_schema()

    db = SessionLocal()
    try:
        users = seed_users(db)
        assets = seed_assets(db)
        logger.info("users_seeded", **users)
        logger.info("assets_seeded", **assets)

        if args.scenarios:
            results = seed_scenarios(db)
            logger.info("scenarios_seeded", count=len(results["ran"]),
                        ran=results["ran"])
        else:
            logger.info("scenarios_skipped",
                        hint="re-run with --scenarios to preload S1..S10")
    finally:
        db.close()


if __name__ == "__main__":
    main()
