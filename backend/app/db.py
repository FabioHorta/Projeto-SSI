from .config import settings
from sqlalchemy import URL
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# setup of the url connection
url = URL.create(
    drivername="postgresql+psycopg", # tells the SQLAlchemy that the db is Postgress and the driver is Psycopg
    username=settings.postgres_user,
    password=settings.postgres_password,
    host=settings.postgres_host,
    port=settings.postgres_port,
    database=settings.postgres_db,
)

engine = create_engine(url, pool_pre_ping=True) # creates the engine; the SQLAlchemy tests a conection before using it
SessionLocal = sessionmaker(bind=engine) 

def get_db():
    db = SessionLocal()
    try:
        yield db # it's like a return, but it puts the function in pause
    finally:
        db.close() # returns the connections to the pool