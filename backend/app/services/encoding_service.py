import base64, binascii

def b64_encode(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")
def b64_decode(data: str) -> str:
    try:
        raw=base64.b64decode(data.encode("ascii"), validate=True)
        return raw.decode("utf-8")
    except UnicodeDecodeError as e: raise ValueError("Le contenu Base64 est valide mais n'est pas du texte UTF-8") from e
    except (binascii.Error, ValueError) as e: raise ValueError("Base64 invalide: caractères non autorisés ou padding incorrect") from e
