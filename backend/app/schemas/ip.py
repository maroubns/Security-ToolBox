from pydantic import BaseModel, Field
class IPAnalyzeRequest(BaseModel):
    value: str = Field(min_length=1, max_length=255)
    sample_size: int = Field(5, ge=0, le=20)
class IPAnalyzeResponse(BaseModel):
    input: str
    valid: bool
    type: str
    version: int | None = None
    details: dict[str, str | int | bool | list[str]] = {}
