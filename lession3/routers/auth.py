from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from database import get_db
from models.user import User
from schemas.auth import RegisterRequest, LoginRequest
from utils.password import hash_password, verify_password
from utils.jwt import create_access_token, decode_access_token

router = APIRouter(prefix="/auth", tags=["Auth"])
security = HTTPBearer()


@router.post("/register")
def register(data: RegisterRequest, db: Session = Depends(get_db)):
    if len(data.password) < 8:
        raise HTTPException(400, "Mật khẩu phải có ít nhất 8 ký tự")

    if not any(c.isupper() for c in data.password):
        raise HTTPException(400, "Mật khẩu phải có ít nhất một chữ hoa")

    if not any(c.islower() for c in data.password):
        raise HTTPException(400, "Mật khẩu phải có ít nhất một chữ thường")

    if not any(c.isdigit() for c in data.password):
        raise HTTPException(400, "Mật khẩu phải có ít nhất một chữ số")

    existing_user = db.query(User).filter(User.email == data.email).first()

    if existing_user:
        raise HTTPException(400, "Email đã tồn tại")

    user = User(
        email=data.email,
        password_hash=hash_password(data.password),
        full_name=data.full_name,
        role="student",
        is_active=True,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {
        "message": "Đăng ký tài khoản thành công",
        "data": {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "role": user.role,
            "is_active": user.is_active,
        },
    }


@router.post("/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()

    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(
            status_code=401, detail="Email hoặc mật khẩu không chính xác"
        )

    if not user.is_active:
        raise HTTPException(status_code=401, detail="Tài khoản đã bị khóa")

    token = create_access_token(
        {"sub": user.email, "user_id": user.id, "role": user.role}, 30
    )

    return {"access_token": token, "token_type": "bearer", "expires_in": 1800}


@router.get("/me")
def get_me(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
):
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

    user_id = payload.get("user_id")

    if not user_id:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")

    user = db.query(User).filter(User.id == user_id).first()

    if not user:
        raise HTTPException(status_code=401, detail="Người dùng không tồn tại")

    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
    }