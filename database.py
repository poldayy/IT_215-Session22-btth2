"""
'Database' mô phỏng bằng dict trong bộ nhớ, lưu nhân viên y tế kèm role.

Muốn nối DB thật (Postgres/MySQL...), chỉ cần thay các hàm bên dưới bằng
câu lệnh SQL/ORM tương ứng — phần còn lại của ứng dụng không cần đổi.
"""

from typing import Literal, Optional, TypedDict

Role = Literal["doctor", "pharmacist"]


class StaffRecord(TypedDict):
    id: int
    username: str
    hashed_password: str  # LUÔN LÀ CHUỖI HASH BCRYPT, KHÔNG BAO GIỜ LÀ PLAINTEXT
    role: Role


class InMemoryStaffDB:
    def __init__(self) -> None:
        self._staff: dict[str, StaffRecord] = {}
        self._next_id: int = 1

    def get_by_username(self, username: str) -> Optional[StaffRecord]:
        return self._staff.get(username)

    def username_exists(self, username: str) -> bool:
        return username in self._staff

    def create_staff(self, username: str, hashed_password: str, role: Role) -> StaffRecord:
        record: StaffRecord = {
            "id": self._next_id,
            "username": username,
            "hashed_password": hashed_password,
            "role": role,
        }
        self._staff[username] = record
        self._next_id += 1
        return record


# Instance dùng chung cho toàn bộ ứng dụng
db = InMemoryStaffDB()
