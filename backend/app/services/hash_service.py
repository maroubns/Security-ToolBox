import hashlib, hmac
WEAK_WARNINGS={"md5":"MD5 est cassé cryptographiquement: à réserver à la vérification d'intégrité héritée, pas à la sécurité moderne.","sha1":"SHA1 est déprécié: à réserver à la vérification d'intégrité héritée, pas aux usages de sécurité modernes."}
def warning_for(algo:str)->str|None: return WEAK_WARNINGS.get(algo)
def hash_bytes(data: bytes, algo: str) -> str: return hashlib.new(algo, data).hexdigest()
def verify_bytes(data: bytes, expected: str, algo: str) -> tuple[bool,str]:
    computed=hash_bytes(data,algo); return hmac.compare_digest(computed.lower(), expected.lower()), computed
