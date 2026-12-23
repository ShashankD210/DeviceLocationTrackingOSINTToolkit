from __future__ import annotations
import hmac, ipaddress, os, re, socket, asyncio
from datetime import datetime, timezone
from pathlib import Path
from fastapi import FastAPI, Depends, Header, HTTPException, File, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
import httpx

ROOT=Path(__file__).resolve().parents[1]
STATIC=ROOT/"static"
APP_TOKEN=os.getenv("OSINT_APP_TOKEN","")
HIBP_API_KEY=os.getenv("HIBP_API_KEY","")
app=FastAPI(title="Sentinel OSINT & Device Privacy",version="2.0.0",docs_url=None,redoc_url=None)

@app.middleware("http")
async def security_headers(request,call_next):
    response=await call_next(request)
    response.headers.update({"X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Permissions-Policy":"camera=(), microphone=(), geolocation=()","Content-Security-Policy":"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"})
    return response

async def require_token(authorization:str|None=Header(default=None)):
    if not APP_TOKEN: raise HTTPException(503,"Server is not configured. Set OSINT_APP_TOKEN.")
    supplied=authorization.removeprefix("Bearer ").strip() if authorization else ""
    if not hmac.compare_digest(supplied,APP_TOKEN): raise HTTPException(401,"A valid application access token is required.")
    return True

class IPRequest(BaseModel): ip:str=Field(min_length=1,max_length=45)
class DomainRequest(BaseModel): domain:str=Field(min_length=3,max_length=253); authorized:bool
class EmailRequest(BaseModel): email:str=Field(min_length=3,max_length=254)

def normalize_domain(value):
    host=value.strip().rstrip(".").lower()
    if "://" in host or "/" in host or ":" in host or not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}",host):
        raise HTTPException(422,"Enter a valid hostname only, such as example.com.")
    return host

def global_ip(value):
    try: address=ipaddress.ip_address(value.strip())
    except ValueError: raise HTTPException(422,"Enter a valid IPv4 or IPv6 address.") from None
    if not address.is_global: raise HTTPException(422,"Private, loopback, link-local, and reserved IP addresses are not queried.")
    return address

@app.get("/api/health")
async def health(): return {"status":"ok","service":"sentinel-web","version":app.version}

@app.post("/api/ip-lookup",dependencies=[Depends(require_token)])
async def ip_lookup(payload:IPRequest):
    address=global_ip(payload.ip)
    async with httpx.AsyncClient(timeout=8,follow_redirects=False) as client:
        try:
            response=await client.get("https://ipwho.is/"+str(address)); response.raise_for_status(); data=response.json()
        except (httpx.HTTPError,ValueError): raise HTTPException(502,"IP intelligence provider is temporarily unavailable.") from None
    if not data.get("success"): raise HTTPException(422,data.get("message","Provider could not resolve this IP."))
    conn=data.get("connection") or {}
    return {"type":"ip-intelligence","queried_at":datetime.now(timezone.utc).isoformat(),"ip":data.get("ip"),"city":data.get("city"),"region":data.get("region"),"country":data.get("country"),"latitude":data.get("latitude"),"longitude":data.get("longitude"),"isp":conn.get("isp"),"organization":conn.get("org"),"asn":conn.get("asn"),"accuracy":"Approximate network location only; not a person's or device's physical location."}

@app.post("/api/domain-audit",dependencies=[Depends(require_token)])
async def domain_audit(payload:DomainRequest):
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
            response=await client.get("https://"+domain+"/",headers={"User-Agent":"SentinelPrivacyAudit/2.0"})
    except httpx.HTTPError: raise HTTPException(502,"Could not complete safe HTTPS homepage request.") from None
    h=response.headers
    checks=[
      {"name":"HTTPS","status":"pass","detail":"Valid TLS connection established."},
      {"name":"Strict-Transport-Security","status":"pass" if "strict-transport-security" in h else "review","detail":h.get("strict-transport-security","Header not observed.")},
      {"name":"Content-Security-Policy","status":"pass" if "content-security-policy" in h else "review","detail":h.get("content-security-policy","Header not observed.")},
      {"name":"X-Content-Type-Options","status":"pass" if h.get("x-content-type-options","").lower()=="nosniff" else "review","detail":h.get("x-content-type-options","Header not observed.")},
      {"name":"Referrer-Policy","status":"pass" if "referrer-policy" in h else "review","detail":h.get("referrer-policy","Header not observed.")},
      {"name":"Permissions-Policy","status":"pass" if "permissions-policy" in h else "review","detail":h.get("permissions-policy","Header not observed.")}]
    return {"type":"authorized-domain-audit","domain":domain,"queried_at":datetime.now(timezone.utc).isoformat(),"http_status":response.status_code,"resolved_addresses":addresses,"checks":checks,"scope":"DNS resolution and one HTTPS homepage request only; no scanning, crawling, exploitation or subdomain enumeration."}

@app.get("/api/device-guides",dependencies=[Depends(require_token)])
async def device_guides():
    return {"type":"device-security-checklist","groups":[
      {"platform":"Apple","items":["Enable multifactor authentication on your Apple Account.","Review Find My on each device you own.","Enable Find My network and Send Last Location where available.","Review trusted devices and remove devices you no longer own.","Verify recovery contacts and account recovery options.","If lost, use Apple's official Find Devices service after signing in."]},
      {"platform":"Android","items":["Use a strong screen lock and enable device encryption.","Review Google Account security and signed-in devices.","Enable Google Find Hub and location settings.","Review offline finding and recent-location options.","Review app permissions and revoke unnecessary location access.","If lost, use Google's official Find Hub while signed in."]},
      {"platform":"Windows","items":["Enable Windows Hello or a strong password.","Review Find my device in Windows settings.","Keep BitLocker/device encryption enabled where supported.","Review Microsoft Account devices and remove retired devices.","Keep Windows and endpoint protection updated.","If lost, use the official Microsoft devices portal."]},
      {"platform":"All devices","items":["Record serial number/IMEI privately; do not publish it.","Use unique passwords and a password manager.","Enable multifactor authentication on primary accounts.","Review active sessions and account recovery details.","Keep backups current and test recovery.","Contact your carrier and local authorities if a device is stolen."]}],"notice":"Checklist guidance only. This platform does not silently locate, monitor or access devices."}

@app.post("/api/metadata-inspect",dependencies=[Depends(require_token)])
async def metadata_inspect(file:UploadFile=File(...)):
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

@app.post("/api/breach-check",dependencies=[Depends(require_token)])
async def breach_check(payload:EmailRequest):
    email=payload.email.strip()
    if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]+",email): raise HTTPException(422,"Enter a valid email address.")
    if not HIBP_API_KEY: raise HTTPException(503,"Breach lookup not configured. Set HIBP_API_KEY on the server.")
    from urllib.parse import quote
    async with httpx.AsyncClient(timeout=10) as client:
        try: response=await client.get("https://haveibeenpwned.com/api/v3/breachedaccount/"+quote(email,safe=""),headers={"hibp-api-key":HIBP_API_KEY,"user-agent":"SentinelPrivacyAudit/2.0"},params={"truncateResponse":"false"})
        except httpx.HTTPError: raise HTTPException(502,"Breach intelligence provider unavailable.") from None
    if response.status_code==404: return {"type":"breach-check","email":email,"breached":False,"breaches":[],"notice":"No matching breaches returned. This is not proof the account was never exposed."}
    if response.status_code==200: return {"type":"breach-check","email":email,"breached":True,"breaches":response.json(),"notice":"Change reused passwords and enable multifactor authentication."}
    raise HTTPException(502,"Provider rejected the request; check API key and rate limits.")

app.mount("/assets",StaticFiles(directory=STATIC),name="assets")
@app.get("/",include_in_schema=False)
async def index(): return FileResponse(STATIC/"index.html")
