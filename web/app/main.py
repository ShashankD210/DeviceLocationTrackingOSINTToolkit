from __future__ import annotations
import asyncio, ipaddress, os, re, socket, json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
import httpx, jwt
from fastapi import FastAPI, Depends, Header, HTTPException, File, UploadFile, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from .database import Base, engine, get_db, User, Device, SavedReport, DATABASE_URL
from .schemas import RegisterIn, LoginIn, DeviceIn, DevicePatch, ReportIn, RoleIn, UserOut
from .security import hash_password, verify_password, issue_session, clear_session, current_user, require_roles, csrf_protect, validate_secret, encrypt_value, decrypt_value, COOKIE_NAME, CSRF_COOKIE

ROOT=Path(__file__).resolve().parents[1]
STATIC=ROOT/"static"
HIBP_API_KEY=os.getenv("HIBP_API_KEY","")
ADMIN_EMAIL=os.getenv("ADMIN_EMAIL","").strip().lower()
ADMIN_PASSWORD=os.getenv("ADMIN_PASSWORD","")
limiter=Limiter(key_func=get_remote_address,storage_uri=os.getenv("REDIS_URL") or "memory://",default_limits=["120/minute"])
app=FastAPI(title="Sentinel OSINT & Device Privacy",version="3.0.0",docs_url=None,redoc_url=None)
app.state.limiter=limiter
app.add_exception_handler(RateLimitExceeded,_rate_limit_exceeded_handler)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=[x.strip() for x in os.getenv("ALLOWED_HOSTS","localhost,127.0.0.1,testserver").split(",") if x.strip()])

@app.middleware("http")
async def security_headers_and_csrf(request,call_next):
    if request.method in {"POST","PUT","PATCH","DELETE"} and request.url.path not in {"/api/auth/login","/api/auth/register"} and request.cookies.get(COOKIE_NAME):
        cookie=request.cookies.get(CSRF_COOKIE,""); header=request.headers.get("x-csrf-token","")
        import secrets
        if not cookie or not header or not secrets.compare_digest(cookie,header):
            from fastapi.responses import JSONResponse
            return JSONResponse({"detail":"CSRF validation failed. Refresh the page and retry."},status_code=403)
    response=await call_next(request)
    response.headers.update({"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Content-Security-Policy":"default-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'","Cache-Control":"no-store"})
    return response

@app.on_event("startup")
def startup():
    validate_secret()
    if DATABASE_URL.startswith("sqlite"): Base.metadata.create_all(bind=engine)
    if ADMIN_EMAIL and ADMIN_PASSWORD:
        if len(ADMIN_PASSWORD)<12: raise RuntimeError("ADMIN_PASSWORD must contain at least 12 characters.")
        db=next(get_db())
        try:
            admin=db.scalar(select(User).where(User.email==ADMIN_EMAIL))
            if admin is None:
                db.add(User(email=ADMIN_EMAIL,password_hash=hash_password(ADMIN_PASSWORD),display_name="Administrator",role="admin"))
                db.commit()
            elif admin.role!="admin":
                admin.role="admin"; db.commit()
        finally: db.close()

class PasswordChangeIn(BaseModel): current_password:str=Field(min_length=1,max_length=128); new_password:str=Field(min_length=12,max_length=128)
class IPRequest(BaseModel): ip:str=Field(min_length=1,max_length=45)
class DomainRequest(BaseModel): domain:str=Field(min_length=3,max_length=253); authorized:bool
class EmailRequest(BaseModel): email:str=Field(min_length=3,max_length=254)

def normalize_domain(value):
    host=value.strip().rstrip(".").lower()
    if "://" in host or "/" in host or ":" in host or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",host):
        raise HTTPException(422,"Enter a valid hostname only, such as example.com.")
    return host

def global_ip(value):
    try: address=ipaddress.ip_address(value.strip())
    except ValueError: raise HTTPException(422,"Enter a valid IPv4 or IPv6 address.") from None
    if not address.is_global: raise HTTPException(422,"Private, loopback, link-local, and reserved IP addresses are not queried.")
    return address

def serialize_device(d):
    return {"id":d.id,"name":d.name,"platform":d.platform,"serial_number":decrypt_value(d.serial_number),"notes":decrypt_value(d.notes),"created_at":d.created_at.isoformat(),"updated_at":d.updated_at.isoformat()}
def serialize_report(r):
    return {"id":r.id,"title":r.title,"report_type":r.report_type,"payload":json.loads(decrypt_value(r.payload)),"created_at":r.created_at.isoformat(),"updated_at":r.updated_at.isoformat()}

@app.get("/api/health")
async def health(): return {"status":"ok","service":"sentinel-web","version":app.version}

@app.post("/api/auth/register")
@limiter.limit("5/minute")
def register(request:Request,payload:RegisterIn,response:Response,db:Session=Depends(get_db)):
    email=str(payload.email).lower()
    if db.scalar(select(User).where(User.email==email)): raise HTTPException(409,"An account with this email already exists.")
    user=User(email=email,password_hash=hash_password(payload.password),display_name=payload.display_name.strip(),role="member")
    db.add(user); db.commit(); db.refresh(user); issue_session(response,user)
    return {"user":UserOut.model_validate(user).model_dump(),"csrf_cookie":CSRF_COOKIE}

@app.post("/api/auth/login")
@limiter.limit("5/minute")
def login(request:Request,payload:LoginIn,response:Response,db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==str(payload.email).lower()))
    if not user or not user.is_active or not verify_password(payload.password,user.password_hash):
        raise HTTPException(401,"Email or password is incorrect.")
    issue_session(response,user)
    return {"user":UserOut.model_validate(user).model_dump(),"csrf_cookie":CSRF_COOKIE}

@app.post("/api/auth/password")
@limiter.limit("5/minute")
def change_password(request:Request,payload:PasswordChangeIn,response:Response,db:Session=Depends(get_db),user:User=Depends(current_user)):
    if not verify_password(payload.current_password,user.password_hash): raise HTTPException(400,"Current password is incorrect.")
    user.password_hash=hash_password(payload.new_password); user.session_version+=1; db.commit(); clear_session(response)
    return {"ok":True,"message":"Password changed. Sign in again with your new password."}

@app.post("/api/auth/logout")
def logout(response:Response,user:User=Depends(current_user),db:Session=Depends(get_db)):
    user.session_version+=1; db.commit(); clear_session(response); return {"ok":True}

@app.get("/api/auth/me")
def me(user:User=Depends(current_user)):
    return {"user":UserOut.model_validate(user).model_dump(),"csrf_cookie":CSRF_COOKIE}

@app.get("/api/admin/users",dependencies=[Depends(csrf_protect)])
def admin_users(db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    users=db.scalars(select(User).order_by(User.created_at.desc()).limit(500)).all()
    return {"users":[UserOut.model_validate(u).model_dump() for u in users]}

@app.patch("/api/admin/users/{user_id}/role",dependencies=[Depends(csrf_protect)])
def admin_set_role(user_id:str,payload:RoleIn,db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    user=db.get(User,user_id)
    if user is None: raise HTTPException(404,"User not found.")
    if user.id==admin.id and payload.role!="admin": raise HTTPException(400,"You cannot remove your own administrator role.")
    user.role=payload.role; user.session_version+=1; db.commit()
    return {"user":UserOut.model_validate(user).model_dump()}

@app.patch("/api/admin/users/{user_id}/status",dependencies=[Depends(csrf_protect)])
def admin_set_status(user_id:str,active:bool,db:Session=Depends(get_db),admin:User=Depends(require_roles("admin"))):
    user=db.get(User,user_id)
    if user is None: raise HTTPException(404,"User not found.")
    if user.id==admin.id and not active: raise HTTPException(400,"You cannot deactivate your own account.")
    user.is_active=active; user.session_version+=1; db.commit()
    return {"user":UserOut.model_validate(user).model_dump()}

@app.get("/api/devices",dependencies=[Depends(csrf_protect)])
def list_devices(db:Session=Depends(get_db),user:User=Depends(current_user)):
    rows=db.scalars(select(Device).where(Device.owner_id==user.id).order_by(Device.created_at.desc())).all()
    return {"devices":[serialize_device(d) for d in rows]}

@app.post("/api/devices",status_code=201,dependencies=[Depends(csrf_protect)])
def create_device(payload:DeviceIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","member"))):
    values=payload.model_dump(); values["serial_number"]=encrypt_value(values["serial_number"]); values["notes"]=encrypt_value(values["notes"]); item=Device(owner_id=user.id,**values); db.add(item); db.commit(); db.refresh(item)
    return {"device":serialize_device(item)}

@app.patch("/api/devices/{device_id}",dependencies=[Depends(csrf_protect)])
def update_device(device_id:str,payload:DevicePatch,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","member"))):
    item=db.scalar(select(Device).where(Device.id==device_id,Device.owner_id==user.id))
    if item is None: raise HTTPException(404,"Device not found.")
    for key,value in payload.model_dump(exclude_unset=True).items():
        if key in {"serial_number","notes"}: value=encrypt_value(value)
        if value is None and key in {"name","platform"}: raise HTTPException(422,"Name and platform cannot be empty.")
        setattr(item,key,value)
    db.commit(); db.refresh(item); return {"device":serialize_device(item)}

@app.delete("/api/devices/{device_id}",dependencies=[Depends(csrf_protect)])
def delete_device(device_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","member"))):
    item=db.scalar(select(Device).where(Device.id==device_id,Device.owner_id==user.id))
    if item is None: raise HTTPException(404,"Device not found.")
    db.delete(item); db.commit(); return {"ok":True}

@app.get("/api/reports",dependencies=[Depends(csrf_protect)])
def list_reports(db:Session=Depends(get_db),user:User=Depends(current_user)):
    rows=db.scalars(select(SavedReport).where(SavedReport.owner_id==user.id).order_by(SavedReport.created_at.desc()).limit(200)).all()
    return {"reports":[serialize_report(r) for r in rows]}

@app.post("/api/reports",status_code=201,dependencies=[Depends(csrf_protect)])
def save_report(payload:ReportIn,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","member"))):
    if len(json.dumps(payload.payload,ensure_ascii=False).encode())>200_000: raise HTTPException(413,"Report payload exceeds 200 KB.")
    item=SavedReport(owner_id=user.id,title=payload.title.strip(),report_type=payload.report_type,payload=encrypt_value(json.dumps(payload.payload,ensure_ascii=False)))
    db.add(item); db.commit(); db.refresh(item); return {"report":serialize_report(item)}

@app.get("/api/reports/{report_id}",dependencies=[Depends(csrf_protect)])
def get_report(report_id:str,db:Session=Depends(get_db),user:User=Depends(current_user)):
    item=db.scalar(select(SavedReport).where(SavedReport.id==report_id,SavedReport.owner_id==user.id))
    if item is None: raise HTTPException(404,"Report not found.")
    return {"report":serialize_report(item)}

@app.delete("/api/reports/{report_id}",dependencies=[Depends(csrf_protect)])
def delete_report(report_id:str,db:Session=Depends(get_db),user:User=Depends(require_roles("admin","member"))):
    item=db.scalar(select(SavedReport).where(SavedReport.id==report_id,SavedReport.owner_id==user.id))
    if item is None: raise HTTPException(404,"Report not found.")
    db.delete(item); db.commit(); return {"ok":True}

@app.post("/api/ip-lookup",dependencies=[Depends(csrf_protect)])
async def ip_lookup(payload:IPRequest,user:User=Depends(current_user)):
    address=global_ip(payload.ip)
    async with httpx.AsyncClient(timeout=8,follow_redirects=False) as client:
        try:
            response=await client.get("https://ipwho.is/"+str(address)); response.raise_for_status(); data=response.json()
        except (httpx.HTTPError,ValueError): raise HTTPException(502,"IP intelligence provider is temporarily unavailable.") from None
    if not data.get("success"): raise HTTPException(422,data.get("message","Provider could not resolve this IP."))
    conn=data.get("connection") or {}
    return {"type":"ip-intelligence","queried_at":datetime.now(timezone.utc).isoformat(),"ip":data.get("ip"),"city":data.get("city"),"region":data.get("region"),"country":data.get("country"),"latitude":data.get("latitude"),"longitude":data.get("longitude"),"isp":conn.get("isp"),"organization":conn.get("org"),"asn":conn.get("asn"),"accuracy":"Approximate network location only; not a person's or device's physical location."}

@app.post("/api/domain-audit",dependencies=[Depends(csrf_protect)])
async def domain_audit(payload:DomainRequest,user:User=Depends(current_user)):
    if not payload.authorized: raise HTTPException(403,"Confirm ownership or written authorization.")
    domain=normalize_domain(payload.domain)
    try: records=await asyncio.to_thread(socket.getaddrinfo,domain,443,type=socket.SOCK_STREAM)
    except socket.gaierror: raise HTTPException(422,"Hostname did not resolve.") from None
    addresses=sorted({item[4][0] for item in records})
    if not addresses: raise HTTPException(422,"Hostname did not resolve.")
    for raw in addresses:
        try:
            if not ipaddress.ip_address(raw).is_global: raise HTTPException(422,"Hostname resolves to a non-public address; request blocked.")
        except ValueError: raise HTTPException(422,"Hostname returned an invalid address.") from None
    try:
        async with httpx.AsyncClient(timeout=8,follow_redirects=False,verify=True) as client:
            response=await client.get("https://"+domain+"/",headers={"User-Agent":"SentinelPrivacyAudit/3.0"})
    except httpx.HTTPError: raise HTTPException(502,"Could not complete safe HTTPS homepage request.") from None
    h=response.headers
    checks=[{"name":"HTTPS","status":"pass","detail":"Valid TLS connection established."}]
    for header in ["strict-transport-security","content-security-policy","x-content-type-options","referrer-policy","permissions-policy"]:
        value=h.get(header,"Header not observed."); checks.append({"name":header,"status":"pass" if value!="Header not observed." else "review","detail":value})
    return {"type":"authorized-domain-audit","domain":domain,"queried_at":datetime.now(timezone.utc).isoformat(),"http_status":response.status_code,"resolved_addresses":addresses,"checks":checks,"scope":"DNS resolution and one HTTPS homepage request only."}

@app.get("/api/device-guides")
def device_guides(user:User=Depends(current_user)):
    return {"type":"device-security-checklist","groups":[
      {"platform":"Apple","items":["Enable multifactor authentication on your Apple Account.","Review Find My on each device you own.","Enable Find My network and Send Last Location where available.","Review trusted devices and remove devices you no longer own.","Verify recovery contacts and account recovery options.","If lost, use Apple's official Find Devices service after signing in."]},
      {"platform":"Android","items":["Use a strong screen lock and enable device encryption.","Review Google Account security and signed-in devices.","Enable Google Find Hub and location settings.","Review offline finding and recent-location options.","Review app permissions and revoke unnecessary location access.","If lost, use Google's official Find Hub while signed in."]},
      {"platform":"Windows","items":["Enable Windows Hello or a strong password.","Review Find my device in Windows settings.","Keep BitLocker/device encryption enabled where supported.","Review Microsoft Account devices and remove retired devices.","Keep Windows and endpoint protection updated.","If lost, use the official Microsoft devices portal."]},
      {"platform":"All devices","items":["Record serial number/IMEI privately; do not publish it.","Use unique passwords and a password manager.","Enable multifactor authentication on primary accounts.","Review active sessions and account recovery details.","Keep backups current and test recovery.","Contact your carrier and local authorities if a device is stolen."]}],"notice":"Checklist guidance only. This platform does not silently locate, monitor or access devices."}

@app.post("/api/metadata-inspect",dependencies=[Depends(csrf_protect)])
async def metadata_inspect(file:UploadFile=File(...),user:User=Depends(current_user)):
    if file.content_type not in {"image/jpeg","image/png","image/tiff","image/webp"}: raise HTTPException(415,"Upload JPEG, PNG, TIFF or WebP.")
    content=await file.read(10*1024*1024+1)
    if len(content)>10*1024*1024: raise HTTPException(413,"Image exceeds 10 MB.")
    try:
        from PIL import Image,ExifTags
        from io import BytesIO
        with Image.open(BytesIO(content)) as image:
            exif=image.getexif(); tags=[]
            for key,value in exif.items():
                name=ExifTags.TAGS.get(key,str(key))
                if name=="GPSInfo":
                    try: gps=image.getexif().get_ifd(ExifTags.IFD.GPSInfo); sensitive=bool(gps)
                    except Exception: sensitive=True
                    tags.append({"tag":name,"value":"GPS metadata present","sensitive":sensitive})
                else: tags.append({"tag":name,"value":str(value)[:300],"sensitive":name in {"SerialNumber","BodySerialNumber","CameraOwnerName"}})
            return {"type":"image-metadata","filename":Path(file.filename or "image").name,"format":image.format,"width":image.width,"height":image.height,"metadata_count":len(tags),"tags":tags,"gps_present":any(t["tag"]=="GPSInfo" and t["sensitive"] for t in tags),"storage":"Processed in memory; not saved to disk."}
    except Exception: raise HTTPException(422,"File is not a supported readable image.") from None

@app.post("/api/breach-check",dependencies=[Depends(csrf_protect)])
async def breach_check(payload:EmailRequest,user:User=Depends(current_user)):
    email=payload.email.strip()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email): raise HTTPException(422,"Enter a valid email address.")
    if not HIBP_API_KEY: raise HTTPException(503,"Breach lookup not configured. Set HIBP_API_KEY on the server.")
    async with httpx.AsyncClient(timeout=10) as client:
        try: response=await client.get("https://haveibeenpwned.com/api/v3/breachedaccount/"+quote(email,safe=""),headers={"hibp-api-key":HIBP_API_KEY,"user-agent":"SentinelPrivacyAudit/3.0"},params={"truncateResponse":"false"})
        except httpx.HTTPError: raise HTTPException(502,"Breach intelligence provider unavailable.") from None
    if response.status_code==404: return {"type":"breach-check","email":email,"breached":False,"breaches":[],"notice":"No matching breaches returned. This is not proof the account was never exposed."}
    if response.status_code==200: return {"type":"breach-check","email":email,"breached":True,"breaches":response.json(),"notice":"Change reused passwords and enable multifactor authentication."}
    raise HTTPException(502,"Provider rejected the request; check API key and rate limits.")

app.mount("/assets",StaticFiles(directory=STATIC),name="assets")
@app.get("/",include_in_schema=False)
async def index(): return FileResponse(STATIC/"index.html")
