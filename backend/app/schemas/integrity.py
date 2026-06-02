from pydantic import BaseModel
class ManifestFile(BaseModel):
    path: str
    size: int
    digest: str
class ManifestResponse(BaseModel):
    algorithm: str
    files: list[ManifestFile]
    manifest: dict
class IntegrityIssue(BaseModel):
    path: str
    status: str
class IntegrityVerifyResponse(BaseModel):
    ok: bool
    passed: int
    issues: list[IntegrityIssue]
