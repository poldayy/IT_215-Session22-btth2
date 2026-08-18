"""
Module bảo mật cho MedCare:
  1. Hash / kiểm tra mật khẩu bằng bcrypt (salt ngẫu nhiên mỗi lần hash
     -> thay thế MD5 cũ, chống Rainbow Table).
  2. Tạo / giải mã JSON Web Token (JWT) ký HMAC-SHA256 (HS256), có claim
     `role` để phân quyền doctor/pharmacist. Khóa bí mật đọc từ biến môi
     trường MEDCARE_SECRET_KEY (không hardcode trong code).
"""

import os
from datetime import datetime, timedelta, timezone
from typing import Optional

import bcrypt
import jwt
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY: Optional[str] = os.getenv("MEDCARE_SECRET_KEY")
JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "20"))

if not SECRET_KEY:
    raise RuntimeError(
        "MEDCARE_SECRET_KEY chưa được cấu hình. Hãy tạo file .env dựa trên "
        ".env.example và điền một chuỗi bí mật đủ mạnh."
    )


# ---------------------------------------------------------------------------
# Phần 1 & 2: Hash và kiểm tra mật khẩu với bcrypt
# ---------------------------------------------------------------------------

def hash_password(plain_password: str) -> str:
    """Sinh salt ngẫu nhiên và hash mật khẩu bằng bcrypt (thay thế MD5 cũ)."""
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """So khớp mật khẩu người dùng nhập với hash đã lưu trong DB."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Phần 3: Cấp phát JWT có role claim
# ---------------------------------------------------------------------------

def create_access_token(username: str, role: str) -> str:
    now = datetime.now(timezone.utc)
    expire = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    payload = {
        "sub": username,                 # Subject: định danh nhân viên y tế
        "role": role,                    # Role-based claim: doctor / pharmacist
        "iat": int(now.timestamp()),     # Issued At
        "exp": int(expire.timestamp()),  # Expiration Time (20 phút)
    }

    token = jwt.encode(payload, SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token


# ---------------------------------------------------------------------------
# Phần 4: Giải mã & xác thực JWT cho các route được bảo vệ
# ---------------------------------------------------------------------------

class TokenError(Exception):
    """Raised khi token không hợp lệ hoặc đã hết hạn."""


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError as exc:
        raise TokenError("Token đã hết hạn") from exc
    except jwt.InvalidTokenError as exc:
        raise TokenError("Token không hợp lệ") from exc
