from pydantic import BaseModel

class HealthResponse(BaseModel):
    status: str
    version: str
    environment: str

class ExportResponse(BaseModel):
    filename: str
    content_type: str
    content: str
