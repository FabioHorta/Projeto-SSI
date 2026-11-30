from logging.config import fileConfig

from sqlalchemy import create_engine
from sqlalchemy import pool

from alembic import context
from app.config import settings
from app.models import Base
from app.auth import oidc_models, key_models, anonymous_models
from app.files import persistence_models
from app.files import sharing_models

# this is the Alembic Config object, which provides access to the values within the .ini file in use.
config = context.config

# Interpret the config file for Python logging.
# This line sets up loggers basically.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata
_feature_metadata = (oidc_models.OidcState, key_models.RegisteredKey,
                     key_models.KeyRegistrationChallenge, persistence_models.EncryptedFile,
                     persistence_models.UploadOperation, anonymous_models.AnonymousInvitation,
                     anonymous_models.AnonymousLoginChallenge, sharing_models.SharedFile,
                     sharing_models.SharedRecipient, sharing_models.OpeningRequest,
                     sharing_models.OpeningApproval, sharing_models.CollectiveDeletionRequest,
                     sharing_models.CollectiveDeletionApproval, sharing_models.SharedFileDeletion)

# other values from the config, defined by the needs of env.py,
# can be acquired:
# my_important_option = config.get_main_option("my_important_option")
# ... etc.


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = settings.database_url
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode.

    In this scenario we need to create an Engine
    and associate a connection with the context.

    """
    connectable = create_engine(
        settings.database_url,
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
