# MedCare – Xác thực Bác sĩ & Cấp quyền Ký Đơn thuốc Điện tử (RBAC + JWT)

## 1. Cấu trúc dự án
```
medcare-auth/
├── main.py             # FastAPI app: đăng ký/đăng nhập + 2 route RBAC
├── auth.py             # Hash/verify mật khẩu (bcrypt) + tạo/giải mã JWT có role claim
├── database.py         # "Database" mô phỏng bằng dict (lưu username, hash, role)
├── schemas.py           # Pydantic models cho request/response
├── requirements.txt
├── .env.example         # Mẫu biến môi trường (KHÔNG chứa key thật)
└── test_results.log     # Log kết quả chạy thử 3 kịch bản bắt buộc
```

## 2. Cài đặt & chạy
```bash
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
# Mở .env, thay MEDCARE_SECRET_KEY bằng giá trị ngẫu nhiên thật:
python3 -c "import secrets; print(secrets.token_hex(32))"

uvicorn main:app --reload
```
Swagger UI: `http://127.0.0.1:8000/docs`

## 3. Ánh xạ yêu cầu đề bài → code

| Yêu cầu | Nơi triển khai |
|---|---|
| Hash mật khẩu bcrypt (thay MD5 cũ), salt ngẫu nhiên | `auth.hash_password()` |
| Lưu kèm role ("doctor"/"pharmacist") | `schemas.RegisterRequest.role`, `database.StaffRecord` |
| Login dùng `bcrypt.checkpw()` | `auth.verify_password()` |
| Lỗi 401 chung chung, không lộ sai user hay sai pass | `main.login()` — 1 `HTTPException` dùng chung cho cả 2 trường hợp, message "Thông tin đăng nhập không chính xác" |
| JWT HS256, claims `sub`, `role`, `iat`, `exp` (20 phút) | `auth.create_access_token()` |
| Secret từ `MEDCARE_SECRET_KEY` trong `.env`, không hardcode | `auth.py` dùng `os.getenv()`, raise lỗi nếu thiếu khi khởi động |
| `POST /api/v1/prescriptions` chỉ cho `doctor`, `pharmacist` → 403 | `main.require_doctor()` dependency |
| `GET /api/v1/prescriptions/view` cho cả 2 role | `main.require_doctor_or_pharmacist()` dependency |
| Token hết hạn / sai chữ ký → 401 ở cả 2 route | `auth.decode_access_token()` bắt riêng `ExpiredSignatureError` / `InvalidTokenError`, dependency `get_current_claims()` convert thành `HTTPException(401)` |

## 4. Luồng phân quyền (RBAC)
- `get_current_claims`: giải mã JWT, kiểm tra chữ ký + hạn dùng, trả về payload (`sub`, `role`, `iat`, `exp`). Sai chữ ký hoặc hết hạn → 401.
- `require_doctor`: gọi `get_current_claims` trước, sau đó chỉ cho qua nếu `role == "doctor"`, ngược lại 403.
- `require_doctor_or_pharmacist`: cho qua nếu role là doctor hoặc pharmacist.
- Route `/prescriptions` (POST) dùng `require_doctor`; route `/prescriptions/view` (GET) dùng `require_doctor_or_pharmacist`.

## 5. Ghi chú bảo mật
- bcrypt thay thế hoàn toàn MD5: mỗi hash có salt ngẫu nhiên riêng, không thể tra cứu bằng Rainbow Table.
- JWT giúp hệ thống stateless — bác sĩ chuyển từ Wifi bệnh viện sang 4G vẫn giữ được phiên làm việc mà không cần session lưu ở server, hạn chế rủi ro session hijacking qua cookie.
- Thời hạn token rút ngắn còn 20 phút theo đúng yêu cầu môi trường y tế, giảm thiệt hại nếu token bị lộ (ví dụ bác sĩ quên đăng xuất trên máy dùng chung).
- Đây là bản demo, dữ liệu lưu trong RAM (mất khi restart). Production cần thêm: HTTPS bắt buộc, refresh token, rate-limit login, audit log truy cập đơn thuốc, và DB thật tuân thủ HIPAA/quy định lưu trữ dữ liệu y tế.

## 6. Kết quả test (chi tiết trong `test_results.log`)
1. Đăng ký 1 bác sĩ + 1 dược sĩ → `201 Created` cho cả hai, có kèm `role`.
2. **Bác sĩ**: đăng nhập → nhận JWT (role="doctor") → gọi `POST /prescriptions` → `201 Created`.
3. **Dược sĩ**: đăng nhập → nhận JWT (role="pharmacist") → gọi `POST /prescriptions` → `403 Forbidden` ("Không đủ quyền hạn...") → gọi `GET /prescriptions/view` → `200 OK`.
4. Token của bác sĩ bị sửa 1 ký tự cuối (giả mạo chữ ký) → gọi `GET /prescriptions/view` → `401 Unauthorized` ("Token không hợp lệ").
