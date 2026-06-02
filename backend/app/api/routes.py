from fastapi import APIRouter, UploadFile, File, Form, Request
from fastapi.responses import PlainTextResponse
from app.core.config import get_settings
from app.schemas.common import HealthResponse
from app.schemas.password import *
from app.schemas.hash import *
from app.schemas.encoding import *
from app.schemas.ip import *
from app.schemas.scan import *
from app.schemas.integrity import *
from app.services.password_service import generate_passwords, analyze_password
from app.services.hash_service import hash_bytes, verify_bytes, warning_for
from app.services.encoding_service import b64_encode, b64_decode
from app.services.ip_service import analyze_ip
from app.services.port_scanner_service import scan_ports, export_results
from app.services.integrity_service import create_manifest, verify_manifest
from app.exceptions.handlers import AppError

router=APIRouter()
@router.get('/health', response_model=HealthResponse)
def health():
    s=get_settings(); return HealthResponse(status='ok', version='2.0.0', environment=s.environment)
@router.get('/dashboard')
def dashboard():
    return {"operations":7,"stats":[{"label":"Modules","value":7},{"label":"Tests cible","value":"80%+"},{"label":"API","value":"FastAPI"}],"recent_activity":["Password analyzer ready","Port scanner protected","IPv4/IPv6 iterators enabled"],"system":{"status":"operational"}}
@router.post('/password/generate', response_model=PasswordGenerateResponse)
def password_generate(req:PasswordGenerateRequest):
    try: pwds=generate_passwords(req.length,req.count,req.include_uppercase,req.include_lowercase,req.include_digits,req.include_symbols)
    except ValueError as e: raise AppError(str(e)) from e
    return PasswordGenerateResponse(passwords=pwds)
@router.post('/password/analyze', response_model=PasswordAnalysis)
def password_analyze(req:PasswordAnalyzeRequest): return analyze_password(req.password)
@router.post('/hash/text', response_model=HashResponse)
def hash_text(req:HashTextRequest): return HashResponse(algorithm=req.algorithm,digest=hash_bytes(req.text.encode(),req.algorithm),warning=warning_for(req.algorithm))
@router.post('/hash/verify', response_model=VerifyResponse)
def hash_verify(req:HashVerifyRequest):
    ok, computed=verify_bytes(req.text.encode(),req.expected_hash,req.algorithm)
    return VerifyResponse(valid=ok,algorithm=req.algorithm,computed=computed,warning=warning_for(req.algorithm))
@router.post('/hash/file', response_model=HashResponse)
async def hash_file(file:UploadFile=File(...), algorithm:Algorithm='sha256'):
    data=await file.read();
    if len(data)>get_settings().max_upload_size_bytes: raise AppError('Fichier trop volumineux',413)
    return HashResponse(algorithm=algorithm,digest=hash_bytes(data,algorithm),warning=warning_for(algorithm))
@router.post('/base64/encode', response_model=Base64Response)
def base64_encode(req:Base64Request): return Base64Response(result=b64_encode(req.data), operation='encode')
@router.post('/base64/decode', response_model=Base64Response)
def base64_decode_route(req:Base64Request):
    try: return Base64Response(result=b64_decode(req.data), operation='decode')
    except ValueError as e: raise AppError(str(e)) from e
@router.post('/ip/analyze', response_model=IPAnalyzeResponse)
def ip_analyze(req:IPAnalyzeRequest): return IPAnalyzeResponse(**analyze_ip(req.value, req.sample_size))
@router.post('/ports/scan', response_model=PortScanResponse)
async def ports_scan(req:PortScanRequest):
    try: return PortScanResponse(**await scan_ports(req.target,req.ports,req.timeout,req.max_workers,get_settings().max_scan_ports))
    except Exception as e: raise AppError(f'Scan refusé ou invalide: {e}') from e
@router.post('/ports/export', response_class=PlainTextResponse)
def ports_export(results:list[PortResult], fmt:str='json'):
    filename, content=export_results([r.model_dump() for r in results], fmt)
    return PlainTextResponse(content, media_type='text/csv' if fmt=='csv' else 'application/json', headers={'Content-Disposition':f'attachment; filename={filename}'})
@router.post('/integrity/manifest', response_model=ManifestResponse)
async def integrity_manifest(files:list[UploadFile]=File(...), algorithm:Algorithm='sha256'):
    pairs=[]
    for f in files:
        data=await f.read(); pairs.append((f.filename or 'file', data))
    manifest=create_manifest(pairs, algorithm)
    return ManifestResponse(algorithm=algorithm, files=manifest['files'], manifest=manifest)
@router.post('/integrity/verify', response_model=IntegrityVerifyResponse)
async def integrity_verify(manifest_json:str=Form(...), files:list[UploadFile]=File(...)):
    import json
    try: manifest=json.loads(manifest_json)
    except json.JSONDecodeError as e: raise AppError('Manifest JSON invalide') from e
    pairs=[(f.filename or 'file', await f.read()) for f in files]
    return IntegrityVerifyResponse(**verify_manifest(pairs, manifest))
