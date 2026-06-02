from pydantic import BaseModel, Field
from typing import Literal
Algorithm = Literal["md5","sha1","sha224","sha256","sha384","sha512"]
class HashTextRequest(BaseModel):
    text: str = Field(max_length=1_000_000)
    algorithm: Algorithm = "sha256"
class HashVerifyRequest(BaseModel):
    text: str = Field(max_length=1_000_000)
    expected_hash: str = Field(pattern=r"^[a-fA-F0-9]{32,128}$")
    algorithm: Algorithm = "sha256"
class HashResponse(BaseModel):
    algorithm: str
    digest: str
    warning: str | None = None
class VerifyResponse(BaseModel):
    valid: bool
    algorithm: str
    computed: str
    warning: str | None = None
