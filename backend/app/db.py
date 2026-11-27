from .config import settings
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# setup of the url connection
url = settings.sqlalchemy_url

engine = create_engine(url, pool_pre_ping=True) # creates the engine; the SQLAlchemy tests a conection before using it
SessionLocal = sessionmaker(bind=engine) 

def get_db():
    db = SessionLocal()
    try:
        yield db # it's like a return, but it puts the function in pause
    finally:
        db.close() # returns the connections to the pool
