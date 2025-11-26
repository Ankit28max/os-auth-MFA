from peewee import *
from database import db
import datetime

class BaseModel(Model):
    class Meta:
        database = db

class User(BaseModel):
    username = CharField(unique=True)
    password_hash = CharField() # Argon2 hash
    totp_secret = CharField(null=True) # Base32 encoded secret
    is_mfa_enabled = BooleanField(default=False)
    created_at = DateTimeField(default=datetime.datetime.now)

class AuditLog(BaseModel):
    user = ForeignKeyField(User, backref='logs')
    event_type = CharField() # 'LOGIN_SUCCESS', 'LOGIN_FAIL', 'MFA_FAIL', etc.
    ip_address = CharField(null=True)
    timestamp = DateTimeField(default=datetime.datetime.now)

def initialize_db():
    db.connect()
    db.create_tables([User, AuditLog], safe=True)
    db.close()
