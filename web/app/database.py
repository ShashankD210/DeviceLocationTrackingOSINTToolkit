from __future__ import annotations
import os, uuid
from datetime import datetime, timezone
from sqlalchemy import create_engine, String, Boolean, DateTime, ForeignKey, Text, JSON
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session
from sqlalchemy.pool import StaticPool

DATABASE_URL=os.getenv("DATABASE_URL","sqlite:///./sentinel.db")
connect_args={"check_same_thread":False} if DATABASE_URL.startswith("sqlite") else {}
if DATABASE_URL.startswith("postgres://"): DATABASE_URL=DATABASE_URL.replace("postgres://","postgresql+psycopg://",1)
elif DATABASE_URL.startswith("postgresql://"): DATABASE_URL=DATABASE_URL.replace("postgresql://","postgresql+psycopg://",1)
engine=create_engine(DATABASE_URL,connect_args=connect_args,pool_pre_ping=True,poolclass=StaticPool if DATABASE_URL in {"sqlite://","sqlite:///:memory:"} else None)
SessionLocal=sessionmaker(bind=engine,autocommit=False,autoflush=False,expire_on_commit=False)

class Base(DeclarativeBase): pass
def now(): return datetime.now(timezone.utc)
def uid(): return str(uuid.uuid4())

class User(Base):
    __tablename__="users"
    id:Mapped[str]=mapped_column(String(36),primary_key=True,default=uid)
    email:Mapped[str]=mapped_column(String(254),unique=True,index=True,nullable=False)
    password_hash:Mapped[str]=mapped_column(String(512),nullable=False)
    display_name:Mapped[str]=mapped_column(String(100),nullable=False)
    role:Mapped[str]=mapped_column(String(20),default="member",nullable=False)
    is_active:Mapped[bool]=mapped_column(Boolean,default=True,nullable=False)
    session_version:Mapped[int]=mapped_column(default=0,nullable=False)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,nullable=False)

class Device(Base):
    __tablename__="devices"
    id:Mapped[str]=mapped_column(String(36),primary_key=True,default=uid)
    owner_id:Mapped[str]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True,nullable=False)
    name:Mapped[str]=mapped_column(String(100),nullable=False)
    platform:Mapped[str]=mapped_column(String(30),nullable=False)
    serial_number:Mapped[str|None]=mapped_column(String(512),nullable=True)
    notes:Mapped[str|None]=mapped_column(Text,nullable=True)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,nullable=False)
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,onupdate=now,nullable=False)

class SavedReport(Base):
    __tablename__="saved_reports"
    id:Mapped[str]=mapped_column(String(36),primary_key=True,default=uid)
    owner_id:Mapped[str]=mapped_column(ForeignKey("users.id",ondelete="CASCADE"),index=True,nullable=False)
    title:Mapped[str]=mapped_column(String(160),nullable=False)
    report_type:Mapped[str]=mapped_column(String(60),nullable=False)
    payload:Mapped[str]=mapped_column(Text,nullable=False)
    created_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,nullable=False)
    updated_at:Mapped[datetime]=mapped_column(DateTime(timezone=True),default=now,onupdate=now,nullable=False)

def get_db():
    db=SessionLocal()
    try: yield db
    finally: db.close()
