"""
models.py
SQLAlchemy models for the secure file storage app.
Uses SQLite by default (DATABASE_URL in .env to override).
"""

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id             = db.Column(db.Integer,  primary_key=True)
    username       = db.Column(db.String(80),  unique=True, nullable=False)
    email          = db.Column(db.String(120), unique=True, nullable=False)
    password_hash  = db.Column(db.String(256), nullable=False)
    wallet_address = db.Column(db.String(42),  nullable=True)   # MetaMask ETH address
    created_at     = db.Column(db.DateTime, default=datetime.utcnow)
    is_active      = db.Column(db.Boolean,  default=True)

    # Relationship to file records
    files = db.relationship("FileRecord", backref="owner", lazy=True)
    audit_logs = db.relationship("AuditLog", backref="user", lazy=True)

    def to_dict(self):
        return {
            "id":             self.id,
            "username":       self.username,
            "email":          self.email,
            "wallet_address": self.wallet_address,
            "created_at":     self.created_at.strftime("%Y-%m-%d %H:%M:%S"),
        }


class FileRecord(db.Model):
    """
    Local mirror of on-chain data for fast queries.
    Source of truth is always the smart contract; this is a cache.
    """
    __tablename__ = "file_records"

    id              = db.Column(db.Integer, primary_key=True)
    user_id         = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    file_name       = db.Column(db.String(255), nullable=False)
    enc_file_name   = db.Column(db.String(260), nullable=False)   # filename + .enc
    file_hash       = db.Column(db.String(64),  nullable=False)   # SHA-256 hex
    tx_hash         = db.Column(db.String(66),  nullable=True)    # Ethereum TX hash
    block_number    = db.Column(db.Integer,     nullable=True)
    chain_index     = db.Column(db.Integer,     nullable=True)    # on-chain record index
    wallet_address  = db.Column(db.String(42),  nullable=True)
    uploaded_at     = db.Column(db.DateTime,    default=datetime.utcnow)

    def to_dict(self):
        return {
            "id":            self.id,
            "file_name":     self.file_name,
            "file_hash":     self.file_hash,
            "tx_hash":       self.tx_hash,
            "block_number":  self.block_number,
            "chain_index":   self.chain_index,
            "wallet_address":self.wallet_address,
            "uploaded_at":   self.uploaded_at.strftime("%Y-%m-%d %H:%M:%S"),
        }


class AuditLog(db.Model):
    """Security/audit timeline events per user."""
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username = db.Column(db.String(80), nullable=True)
    action = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(16), nullable=False, default="info")
    message = db.Column(db.String(512), nullable=False)
    ip_address = db.Column(db.String(64), nullable=True)
    user_agent = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
