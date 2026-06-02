import hashlib, json, os, tempfile
from pathlib import Path

def safe_name(name:str)->str: return Path(name).name.replace('..','_')
def digest_bytes(data:bytes, algo:str)->str: return hashlib.new(algo,data).hexdigest()
def create_manifest(files: list[tuple[str, bytes]], algo:str="sha256") -> dict:
    entries=[]
    for filename,data in files:
        entries.append({"path":safe_name(filename),"size":len(data),"digest":digest_bytes(data,algo)})
    return {"algorithm":algo,"files":entries}
def verify_manifest(files: list[tuple[str, bytes]], manifest:dict) -> dict:
    algo=manifest.get("algorithm","sha256"); by_name={safe_name(n):data for n,data in files}; passed=0; issues=[]
    for item in manifest.get("files",[]):
        name=safe_name(item["path"]); data=by_name.get(name)
        if data is None: issues.append({"path":name,"status":"missing"}); continue
        if digest_bytes(data,algo)==item["digest"]: passed+=1
        else: issues.append({"path":name,"status":"modified"})
    return {"ok":not issues,"passed":passed,"issues":issues}
