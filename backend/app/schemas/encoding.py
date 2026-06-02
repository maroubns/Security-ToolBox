from typing import Literal
from pydantic import BaseModel, Field
class Base64Request(BaseModel):
    data: str = Field(max_length=1_000_000)
class Base64Response(BaseModel):
    result: str
    operation: Literal["encode", "decode"]
