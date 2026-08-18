from typing import Literal

from pydantic import BaseModel, Field

Role = Literal["doctor", "pharmacist"]


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, max_length=128)
    role: Role


class RegisterResponse(BaseModel):
    id: int
    username: str
    role: Role


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int


class PrescriptionCreateRequest(BaseModel):
    patient_name: str
    medication: str
    dosage: str


class PrescriptionCreateResponse(BaseModel):
    message: str
    prescription_id: int
    created_by: str


class PrescriptionViewResponse(BaseModel):
    message: str
    viewed_by: str
    role: Role
