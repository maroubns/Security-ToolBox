import math, re, secrets, string
from app.schemas.password import PasswordAnalysis

def generate_passwords(length:int, count:int, upper:bool, lower:bool, digits:bool, symbols:bool) -> list[str]:
    groups=[]
    if upper: groups.append(string.ascii_uppercase)
    if lower: groups.append(string.ascii_lowercase)
    if digits: groups.append(string.digits)
    if symbols: groups.append("!@#$%^&*()-_=+[]{}:,.?/")
    if not groups: raise ValueError("Au moins un jeu de caractères doit être activé")
    alphabet="".join(groups)
    out=[]
    for _ in range(count):
        chars=[secrets.choice(g) for g in groups if length >= len(groups)]
        chars += [secrets.choice(alphabet) for _ in range(length-len(chars))]
        secrets.SystemRandom().shuffle(chars)
        out.append("".join(chars))
    return out

def analyze_password(password: str) -> PasswordAnalysis:
    charset=0; rec=[]
    checks=[(r"[a-z]",26,"Ajouter des minuscules"),(r"[A-Z]",26,"Ajouter des majuscules"),(r"\d",10,"Ajouter des chiffres"),(r"[^A-Za-z0-9]",32,"Ajouter des symboles")]
    for pat,size,msg in checks:
        if re.search(pat,password): charset += size
        else: rec.append(msg)
    entropy = 0.0 if charset==0 else len(password)*math.log2(charset)
    score=min(100, int(entropy*1.4))
    weak=["password","admin","qwerty","azerty","letmein","welcome"]
    if len(password)<12: rec.append("Utiliser au moins 12 caractères"); score-=15
    if any(w in password.lower() for w in weak): rec.append("Éviter les mots de passe communs"); score-=30
    if re.search(r"(.)\1{3,}", password): rec.append("Éviter les répétitions longues"); score-=15
    score=max(0, min(100, score))
    strength = "faible" if score<40 else "moyen" if score<70 else "fort" if score<90 else "excellent"
    hint = "instantané" if entropy<40 else "heures/jours" if entropy<60 else "années" if entropy<90 else "très longue durée"
    return PasswordAnalysis(score=score,strength=strength,entropy_bits=round(entropy,2),crack_time_hint=hint,recommendations=rec[:6])
