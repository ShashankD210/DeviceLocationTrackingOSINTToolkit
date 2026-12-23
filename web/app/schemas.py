from pydantic import BaseModel, EmailStr, Field, ConfigDict
from typing import Any, Literal

class RegisterIn(BaseModel):
    email:EmailStr
    password:str=Field(min_length=12,max_length=128)
    display_name:str=Field(min_length=1,max_length=100)
class LoginIn(BaseModel):
    email:EmailStr
    password:str=Field(min_length=1,max_length=128)
class DeviceIn(BaseModel):
    name:str=Field(min_length=1,max_length=100)
    platform:Literal["Apple","Android","Windows","Linux","Other"]
    serial_number:str|None=Field(default=None,max_length=128)
    notes:str|None=Field(default=None,max_length=2000)
class DevicePatch(BaseModel):
    name:str|None=Field(default=None,min_length=1,max_length=100)
    platform:Literal["Apple","Android","Windows","Linux","Other"]|None=None
    serial_number:str|None=Field(default=None,max_length=128)
    notes:str|None=Field(default=None,max_length=2000)
class ReportIn(BaseModel):
    title:str=Field(min_length=1,max_length=160)
    report_type:str=Field(min_length=1,max_length=60)
    payload:dict[str,Any]
class RoleIn(BaseModel):
    role:Literal["admin","member","viewer"]
class UserOut(BaseModel):
    model_config=ConfigDict(from_attributes=True)
    id:str
    email:EmailStr
    display_name:str
    role:str
    is_active:bool
