from sqlalchemy.orm import Session
from models.user import User
from utils.password import hash_password, verify_password
from utils.jwt import create_access_token


def register_user(db: Session, email: str, password: str, full_name: str):
    existing_user = db.query(User).filter(User.email == email).first()

    if existing_user:
        return None

    user = User(
        email=email,
        password_hash=hash_password(password),
        full_name=full_name,
        role="student",
        is_active=True,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


def login_user(db: Session, email: str, password: str):
    user = db.query(User).filter(User.email == email).first()

    if not user:
        return None

    if not verify_password(password, user.password_hash):
        return None

    if not user.is_active:
        return "inactive"

    token = create_access_token(
        {"sub": user.email, "user_id": user.id, "role": user.role}, 30
    )

    return token