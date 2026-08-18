"""
MedCare - Hệ thống xác thực bác sĩ & cấp quyền ký đơn thuốc điện tử.
Chạy thử: uvicorn main:app --reload
Xem docs tự sinh tại: http://127.0.0.1:8000/docs
"""

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from auth import (
    ACCESS_TOKEN_EXPIRE_MINUTES,
    TokenError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from database import db
from schemas import (
    LoginRequest,
    PrescriptionCreateRequest,
    PrescriptionCreateResponse,
    PrescriptionViewResponse,
    RegisterRequest,
    RegisterResponse,
    TokenResponse,
)

app = FastAPI(
    title="MedCare Auth & E-Prescription Service",
    description="Xác thực nhân viên y tế + phân quyền doctor/pharmacist bằng bcrypt + JWT",
    version="1.0.0",
)

bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    description="Nhập access token nhận được từ /api/v1/medical/login",
)

# In-memory "bảng" đơn thuốc chỉ để demo luồng tạo/xem
_prescriptions: list[dict] = []
_next_prescription_id = 1


# ---------------------------------------------------------------------------
# Phần 1: Đăng ký tài khoản nhân viên y tế
# ---------------------------------------------------------------------------

@app.post(
    "/api/v1/medical/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Auth"],
)
def register(payload: RegisterRequest) -> RegisterResponse:
    if db.username_exists(payload.username):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username đã tồn tại.",
        )

    hashed = hash_password(payload.password)  # bcrypt, KHÔNG BAO GIỜ lưu plaintext
    staff = db.create_staff(
        username=payload.username, hashed_password=hashed, role=payload.role
    )

    return RegisterResponse(id=staff["id"], username=staff["username"], role=staff["role"])


# ---------------------------------------------------------------------------
# Phần 2 & 3: Đăng nhập, xác thực mật khẩu và cấp JWT có role claim
# ---------------------------------------------------------------------------

@app.post("/api/v1/medical/login", response_model=TokenResponse, tags=["Auth"])
def login(payload: LoginRequest) -> TokenResponse:
    staff = db.get_by_username(payload.username)

    # Thông báo lỗi CHUNG CHUNG dù sai username hay sai password
    generic_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Thông tin đăng nhập không chính xác",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if staff is None:
        raise generic_error

    if not verify_password(payload.password, staff["hashed_password"]):
        raise generic_error

    token = create_access_token(username=staff["username"], role=staff["role"])

    return TokenResponse(
        access_token=token,
        expires_in_minutes=ACCESS_TOKEN_EXPIRE_MINUTES,
    )


# ---------------------------------------------------------------------------
# Dependencies dùng chung: lấy payload / role hiện tại từ JWT
# ---------------------------------------------------------------------------

def get_current_claims(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
) -> dict:
    token = credentials.credentials
    try:
        payload = decode_access_token(token)
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not payload.get("sub") or not payload.get("role"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return payload


def require_doctor(claims: dict = Depends(get_current_claims)) -> dict:
    if claims["role"] != "doctor":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không đủ quyền hạn. Chỉ bác sĩ (doctor) được tạo đơn thuốc.",
        )
    return claims


def require_doctor_or_pharmacist(claims: dict = Depends(get_current_claims)) -> dict:
    if claims["role"] not in ("doctor", "pharmacist"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không đủ quyền hạn.",
        )
    return claims


# ---------------------------------------------------------------------------
# Phần 4: Route được bảo vệ - tạo & xem đơn thuốc theo role
# ---------------------------------------------------------------------------

@app.post(
    "/api/v1/prescriptions",
    response_model=PrescriptionCreateResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Prescriptions"],
)
def create_prescription(
    payload: PrescriptionCreateRequest,
    claims: dict = Depends(require_doctor),
) -> PrescriptionCreateResponse:
    global _next_prescription_id
    record = {
        "id": _next_prescription_id,
        "patient_name": payload.patient_name,
        "medication": payload.medication,
        "dosage": payload.dosage,
        "created_by": claims["sub"],
    }
    _prescriptions.append(record)
    prescription_id = _next_prescription_id
    _next_prescription_id += 1

    return PrescriptionCreateResponse(
        message="Đơn thuốc đã được tạo thành công.",
        prescription_id=prescription_id,
        created_by=claims["sub"],
    )


@app.get(
    "/api/v1/prescriptions/view",
    response_model=PrescriptionViewResponse,
    tags=["Prescriptions"],
)
def view_prescriptions(
    claims: dict = Depends(require_doctor_or_pharmacist),
) -> PrescriptionViewResponse:
    return PrescriptionViewResponse(
        message=f"Có {len(_prescriptions)} đơn thuốc trong hệ thống.",
        viewed_by=claims["sub"],
        role=claims["role"],
    )
