import os

from sqlalchemy import create_engine

from alembic import context
from app.db.models import Base

target_metadata = Base.metadata


def _url() -> str:
    return os.environ.get("DATABASE_URL", "sqlite:///data/registry.db")


def run_migrations_offline() -> None:
    context.configure(url=_url(), target_metadata=target_metadata, literal_binds=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = create_engine(_url())
    with engine.connect() as conn:
        context.configure(connection=conn, target_metadata=target_metadata)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
