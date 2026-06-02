from pydantic import BaseModel, Field, field_validator
class PortScanRequest(BaseModel):
    target: str = Field(min_length=1, max_length=253)
    ports: str = Field(default="common", max_length=6000)
    timeout: float = Field(default=1.0, ge=0.1, le=5.0)
    max_workers: int = Field(default=50, ge=1, le=100)
    @field_validator("target")
    @classmethod
    def no_scheme(cls, v: str) -> str:
        if "://" in v or "/" in v: raise ValueError("Saisir uniquement une IP ou un domaine, sans protocole ni chemin")
        return v.strip()
class PortResult(BaseModel):
    port: int
    state: str
    service: str
class PortScanResponse(BaseModel):
    scan_id: str
    target: str
    resolved_ip: str
    scanned: int
    open_ports: list[PortResult]
    duration_ms: int
