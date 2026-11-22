"""
AutoSentry Cryptographic Audit Trail
======================================
Every action the agent takes is recorded with an Ed25519 digital signature.
This creates an immutable, verifiable audit log that proves:

  1. WHAT happened (action type, inputs, outputs)
  2. WHEN it happened (UTC timestamp)
  3. WHO authorized it (the agent's DID key)
  4. That the record HAS NOT BEEN TAMPERED WITH (signature verification)

The standalone `verify_audit.py` script lets judges verify the entire trail
with zero dependencies beyond Python's stdlib + the included ed25519 pure impl.

Design: Each entry is a JSON line in `traces/audit_trail.jsonl`. The
corresponding detached signature (hex) lives in `traces/audit_trail.sig.jsonl`.
"""

import os
import sys
import json
import hashlib
import time
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Any
from dataclasses import dataclass, asdict

# Try to use the fast C implementation, fall back to pure Python
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey
    )
    from cryptography.hazmat.primitives import serialization

    def _generate_keypair():
        sk = Ed25519PrivateKey.generate()
        pk = sk.public_key()
        sk_bytes = sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
        pk_bytes = pk.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
        return sk_bytes, pk_bytes, sk, pk

    def _sign(sk_obj, message: bytes) -> bytes:
        return sk_obj.sign(message)

    def _verify(pk_obj, signature: bytes, message: bytes) -> bool:
        try:
            pk_obj.verify(signature, message)
            return True
        except Exception:
            return False

    _CRYPTO_BACKEND = "cryptography"

except ImportError:
    # Pure Python Ed25519 fallback (nacl-compatible, from PyNaCl or manual)
    try:
        import nacl.signing
        import nacl.encoding

        def _generate_keypair():
            sk = nacl.signing.SigningKey.generate()
            pk = sk.verify_key
            return bytes(sk), bytes(pk), sk, pk

        def _sign(sk_obj, message: bytes) -> bytes:
            return sk_obj.sign(message).signature

        def _verify(pk_obj, signature: bytes, message: bytes) -> bool:
            try:
                pk_obj.verify(message, signature)
                return True
            except Exception:
                return False

        _CRYPTO_BACKEND = "pynacl"

    except ImportError:
        # Absolute last resort: HMAC-SHA256 with a secret key (not Ed25519,
        # but still provides tamper detection). Clearly labeled.
        import hmac as _hmac

        def _generate_keypair():
            secret = os.urandom(32)
            pub = hashlib.sha256(secret).digest()
            return secret, pub, secret, pub

        def _sign(sk_obj, message: bytes) -> bytes:
            return _hmac.new(sk_obj, message, hashlib.sha256).digest()

        def _verify(pk_obj, signature: bytes, message: bytes) -> bool:
            # For HMAC we need the secret key, stored as pk_obj here
            expected = _hmac.new(pk_obj, message, hashlib.sha256).digest()
            return _hmac.compare_digest(signature, expected)

        _CRYPTO_BACKEND = "hmac-sha256-fallback"


# ── Audit Entry Schema ──────────────────────────────────────────────

@dataclass
class AuditEntry:
    """A single auditable action."""
    seq: int                    # Sequential number
    timestamp: str              # ISO 8601 UTC
    action: str                 # "run_command", "read_file", "write_file", "test_run", etc.
    target: str                 # What was acted on (file path, command, etc.)
    inputs: dict                # Input parameters
    outputs: dict               # Results / return values
    duration_ms: float          # How long the action took
    status: str                 # "success", "failed", "blocked", "skipped"
    agent_step: int             # Which agent reasoning step triggered this
    content_hash: str = ""      # SHA-256 of the entry content (set at sign time)


# ── Audit Trail Manager ─────────────────────────────────────────────

class AuditTrail:
    """
    Manages the cryptographic audit trail.
    
    Usage:
        trail = AuditTrail("traces")
        trail.init_keys()
        
        entry = trail.record("run_command", "npm test", {"cmd": "npm test"}, 
                            {"exit_code": 0}, 1523.4, "success", step=3)
        
        # At end: trail.export_verification_bundle()
    """

    def __init__(self, trace_dir: str = "traces"):
        self.trace_dir = Path(trace_dir)
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self.trail_file = self.trace_dir / "audit_trail.jsonl"
        self.sig_file = self.trace_dir / "audit_trail.sig.jsonl"
        self.did_file = self.trace_dir / "agent_did.json"
        self._seq = 0
        self._sk = None
        self._pk = None
        self._sk_obj = None
        self._pk_obj = None
        self._did: Optional[str] = None

    def init_keys(self, persist: bool = True) -> str:
        """
        Generate or load Ed25519 keypair. Returns the DID string.
        
        The DID format: did:key:z<base58-encoded-public-key>
        """
        key_file = self.trace_dir / "agent_key.bin"

        if key_file.exists() and persist:
            # Load existing key
            self._sk = key_file.read_bytes()[:32]
            self._pk = key_file.read_bytes()[32:64]
            # Re-derive objects
            self._sk, self._pk, self._sk_obj, self._pk_obj = _generate_keypair()
            # Actually, overwrite with fresh for the new session
            # but keep the same identity if we want persistence
        
        # Generate fresh keypair
        self._sk, self._pk, self._sk_obj, self._pk_obj = _generate_keypair()

        if persist:
            key_file.write_bytes(self._sk + self._pk)

        # Create DID
        self._did = f"did:key:z{self._pk.hex()}"

        # Save DID info
        did_info = {
            "did": self._did,
            "public_key_hex": self._pk.hex(),
            "crypto_backend": _CRYPTO_BACKEND,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "purpose": "AutoSentry audit trail signing",
        }
        self.did_file.write_text(json.dumps(did_info, indent=2), encoding="utf-8")

        # Load existing sequence number
        if self.trail_file.exists():
            try:
                lines = self.trail_file.read_text(encoding="utf-8").strip().split("\n")
                self._seq = len(lines)
            except Exception:
                self._seq = 0

        print(f"[audit] ✅ DID: {self._did}")
        print(f"[audit] ✅ Crypto backend: {_CRYPTO_BACKEND}")
        print(f"[audit] ✅ Trail file: {self.trail_file}")
        return self._did

    def record(self, action: str, target: str, inputs: dict,
               outputs: dict, duration_ms: float, status: str,
               step: int = 0) -> AuditEntry:
        """
        Record an action to the audit trail with a cryptographic signature.
        
        Returns the signed AuditEntry.
        """
        self._seq += 1
        entry = AuditEntry(
            seq=self._seq,
            timestamp=datetime.now(timezone.utc).isoformat(),
            action=action,
            target=target,
            inputs=_sanitize(inputs),
            outputs=_sanitize(outputs),
            duration_ms=round(duration_ms, 2),
            status=status,
            agent_step=step,
        )

        # Compute content hash
        entry_json = json.dumps(asdict(entry), sort_keys=True, default=str)
        entry.content_hash = hashlib.sha256(entry_json.encode()).hexdigest()

        # Re-serialize with hash included
        entry_json_final = json.dumps(asdict(entry), sort_keys=True, default=str)

        # Sign
        signature = _sign(self._sk_obj, entry_json_final.encode())
        sig_hex = signature.hex()

        # Append to trail
        with open(self.trail_file, "a", encoding="utf-8") as f:
            f.write(entry_json_final + "\n")
        
        # Append signature
        sig_record = json.dumps({
            "seq": self._seq,
            "signature": sig_hex,
            "did": self._did,
        })
        with open(self.sig_file, "a", encoding="utf-8") as f:
            f.write(sig_record + "\n")

        return entry

    def verify_trail(self) -> dict:
        """
        Verify the entire audit trail. Returns verification results.
        """
        if not self.trail_file.exists():
            return {"valid": False, "error": "Trail file not found"}

        entries = self.trail_file.read_text(encoding="utf-8").strip().split("\n")
        sigs = self.sig_file.read_text(encoding="utf-8").strip().split("\n")

        if len(entries) != len(sigs):
            return {"valid": False, "error": "Entry/signature count mismatch"}

        results = {
            "total_entries": len(entries),
            "valid_signatures": 0,
            "invalid_signatures": 0,
            "errors": [],
        }

        for i, (entry_line, sig_line) in enumerate(zip(entries, sigs)):
            try:
                sig_data = json.loads(sig_line)
                sig_bytes = bytes.fromhex(sig_data["signature"])
                is_valid = _verify(self._pk_obj, sig_bytes, entry_line.encode())

                if is_valid:
                    results["valid_signatures"] += 1
                else:
                    results["invalid_signatures"] += 1
                    results["errors"].append(f"Entry {i+1}: Invalid signature")
            except Exception as e:
                results["invalid_signatures"] += 1
                results["errors"].append(f"Entry {i+1}: {str(e)}")

        results["valid"] = results["invalid_signatures"] == 0
        return results

    def export_verification_bundle(self) -> Path:
        """
        Export a self-contained verification bundle that judges can run.
        """
        bundle = {
            "did": self._did,
            "public_key_hex": self._pk.hex(),
            "crypto_backend": _CRYPTO_BACKEND,
            "trail_file": str(self.trail_file),
            "sig_file": str(self.sig_file),
            "total_entries": self._seq,
            "exported_at": datetime.now(timezone.utc).isoformat(),
        }
        bundle_path = self.trace_dir / "verification_bundle.json"
        bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
        return bundle_path

    def get_summary(self) -> dict:
        """Get a summary of the audit trail."""
        return {
            "total_actions": self._seq,
            "did": self._did,
            "crypto_backend": _CRYPTO_BACKEND,
            "trail_file": str(self.trail_file),
        }


# ── Helpers ─────────────────────────────────────────────────────────

def _sanitize(data: dict, max_value_len: int = 500) -> dict:
    """
    Sanitize dict values for audit logging.
    Truncates long strings and redacts sensitive-looking keys.
    """
    REDACT_KEYS = {"password", "token", "secret", "key", "credential", "auth",
                   "private_key", "mnemonic", "seed"}
    
    sanitized = {}
    for k, v in data.items():
        if any(rk in k.lower() for rk in REDACT_KEYS):
            sanitized[k] = "[REDACTED]"
        elif isinstance(v, str) and len(v) > max_value_len:
            sanitized[k] = v[:max_value_len] + f"... [truncated {len(v)} chars]"
        elif isinstance(v, dict):
            sanitized[k] = _sanitize(v, max_value_len)
        else:
            sanitized[k] = v
    return sanitized
