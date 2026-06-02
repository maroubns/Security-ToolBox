from pydantic import BaseModel, Field

class PasswordGenerateRequest(BaseModel):
    length: int = Field(20, ge=8, le=128)
    include_uppercase: bool = True
    include_lowercase: bool = True
    include_digits: bool = True
    include_symbols: bool = True
    count: int = Field(1, ge=1, le=20)

class PasswordAnalyzeRequest(BaseModel):
    password: str = Field(min_length=1, max_length=512)

class PasswordAnalysis(BaseModel):
    score: int
    strength: str
    entropy_bits: float
    crack_time_hint: str
    recommendations: list[str]

class PasswordGenerateResponse(BaseModel):
    passwords: list[str]
