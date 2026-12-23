from __future__ import annotations
import os, secrets
from datetime import datetime, timedelta, timezone
import jwt, json
from cryptography.fernet import Fernet, InvalidToken
from pwdlib import PasswordHash
from fastapi import HTTPException, Request, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session
from .database import get_db, User

password_hash=PasswordHash.recommended()
JWT_SECRET=os.getenv("JWT_SECRET","")
FIELD_ENCRYPTION_KEY=os.getenv("FIELD_ENCRYPTION_KEY","")
JWT_ALGORITHM="HS256"
SESSION_HOURS=int(os.getenv("SESSION_HOURS","12"))
COOKIE_SECURE=os.getenv("COOKIE_SECURE","true").lower()=="true"
COOKIE_NAME="sentinel_session"
CSRF_COOKIE="sentinel_csrf"

def validate_secret():
    if len(JWT_SECRET)<32:
        raise RuntimeError("JWT_SECRET must contain at least 32 characters.")
    try: Fernet(FIELD_ENCRYPTION_KEY.encode())
    except Exception: raise RuntimeError("FIELD_ENCRYPTION_KEY must be a valid Fernet key; generate one with Fernet.generate_key().") from None

def encrypt_value(value:str|None)->str|None:
    if value is None: return None
    return Fernet(FIELD_ENCRYPTION_KEY.encode()).encrypt(value.encode()).decode()

def decrypt_value(value:str|None)->str|None:
    if value is None: return None
    try: return Fernet(FIELD_ENCRYPTION_KEY.encode()).decrypt(value.encode()).decode()
    except InvalidToken: raise RuntimeError("Encrypted record cannot be decrypted. Verify FIELD_ENCRYPTION_KEY and backups.") from None

def hash_password(password:str)->str:
    return password_hash.hash(password)

def verify_password(password:str,hashed:str)->bool:
    try: return password_hash.verify(password,hashed)
    except Exception: return False

def issue_session(response,user:User):
    now=datetime.now(timezone.utc)
    token=jwt.encode({"sub":user.id,"role":user.role,"iat":now,"exp":now+timedelta(hours=SESSION_HOURS),"jti":secrets.token_urlsafe(16),"sv":user.session_version},JWT_SECRET,algorithm=JWT_ALGORITHM)
    csrf=secrets.token_urlsafe(32)
    response.set_cookie(COOKIE_NAME,token,httponly=True,secure=COOKIE_SECURE,samesite="lax",max_age=SESSION_HOURS*3600,path="/")
    response.set_cookie(CSRF_COOKIE,csrf,httponly=False,secure=COOKIE_SECURE,samesite="lax",max_age=SESSION_HOURS*3600,path="/")

def clear_session(response):
    response.delete_cookie(COOKIE_NAME,path="/",secure=COOKIE_SECURE,samesite="lax")
    response.delete_cookie(CSRF_COOKIE,path="/",secure=COOKIE_SECURE,samesite="lax")

def current_user(request:Request,db:Session=Depends(get_db))->User:
    token=request.cookies.get(COOKIE_NAME)
    if not token: raise HTTPException(401,"Please sign in.")
    try:
        payload=jwt.decode(token,JWT_SECRET,algorithms=[JWT_ALGORITHM],options={"require":["sub","exp","iat"]})
        user=db.scalar(select(User).where(User.id==payload["sub"],User.is_active.is_(True)))
    except (jwt.InvalidTokenError,KeyError,TypeError):
        raise HTTPException(401,"Session expired. Please sign in again.") from None
    if user is None or payload.get("sv")!=user.session_version: raise HTTPException(401,"Session is no longer valid. Please sign in again.")
    return user

def csrf_protect(request:Request):
    if request.method in {"POST","PUT","PATCH","DELETE"}:
        cookie=request.cookies.get(CSRF_COOKIE,"")
        header=request.headers.get("x-csrf-token","")
        if not cookie or not header or not secrets.compare_digest(cookie,header):
            raise HTTPException(403,"CSRF validation failed. Refresh the page and retry.")

def require_roles(*roles):
    def check(user:User=Depends(current_user)):
        if user.role not in roles: raise HTTPException(403,"Your account role cannot perform this action.")
        return user
    return check
