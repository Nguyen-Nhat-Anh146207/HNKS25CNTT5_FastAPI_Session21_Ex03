from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

Data_URL = "mysql+pymysql://root:14627001@localhost:3306/login_db"
engine = create_engine(Data_URL, echo = True)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind = engine)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()