# File utama API yang menjadi core logic dari layanan keamanan (security service)
# Peran server dijelaskan pada soal
# TIPS: Gunakan file .txt sederhana untuk menyimpan data-data pengguna

from fastapi import FastAPI, HTTPException, UploadFile, File, Form, Depends
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional, List
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from datetime import datetime
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
import base64
import hashlib
import json
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from datetime import datetime, timedelta
import secrets
import PyPDF2
import io

# File untuk persistensi data
KEYS_FILE = "keys.json"
MESSAGES_FILE = "messages.json"

# Konfigurasi Static Entry
STATIC_ENTRY = "SECURITY_SERVICE_V1"

# Konfigurasi utama
app = FastAPI(title="Security Service", version="1.0.0")

# Konfigurasi JWT
SECRET_KEY = secrets.token_urlsafe(32)  # generate random secret key
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

security = HTTPBearer()

# "Database" sederhana untuk multiuser
public_keys_db = {}  # format: {user_id: {"key": "...", "hash": "..."}}
message_queue = {}   # format: {receiver_id: [list_of_messages]}
sessions = {} 

def encrypt_symmetric(plaintext: bytes):
    key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)

    ciphertext = aesgcm.encrypt(nonce, plaintext, None)

    return {
        "aes_key": base64.b64encode(key).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }

def encrypt_key_asymmetric(aes_key_b64: str, receiver_pubkey_pem: bytes):
    public_key = serialization.load_pem_public_key(receiver_pubkey_pem)

    encrypted_key = public_key.encrypt(
        base64.b64decode(aes_key_b64),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(encrypted_key).decode()

def create_session(user_id: str) -> str:
    """Buat session token (JWT) dan simpan state minimal"""
    token = create_access_token({"sub": user_id})
    expires = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    sessions[token] = {"user_id": user_id, "expires": expires}
    return token

def verify_session(token: str) -> Optional[str]:
    """Cek apakah token valid dan belum expired"""
    session = sessions.get(token)
    if not session:
        return None
    if session["expires"] < datetime.utcnow():
        # session expired, hapus
        del sessions[token]
        return None
    return session["user_id"]

def load_keys_from_file():
    """Memuat public keys dari file untuk persistensi data multiuser"""
    global public_keys_db
    if os.path.exists(KEYS_FILE):
        with open(KEYS_FILE, "r") as f:
            public_keys_db = json.load(f)


def save_keys_to_file():
    """Menyimpan public keys ke file untuk persistensi data multiuser"""
    with open(KEYS_FILE, "w") as f:
        json.dump(public_keys_db, f, indent=2)


def load_messages_from_file():
    """Memuat pesan dari file untuk persistensi data multiuser"""
    global message_queue
    if os.path.exists(MESSAGES_FILE):
        with open(MESSAGES_FILE, "r") as f:
            message_queue = json.load(f)


def save_messages_to_file():
    """Menyimpan pesan ke file untuk persistensi data multiuser"""
    with open(MESSAGES_FILE, "w") as f:
        json.dump(message_queue, f, indent=2)


def verify_public_key_integrity(user_id: str) -> bool:
    """Memverifikasi integritas public key dengan static entry"""
    if user_id not in public_keys_db:
        return False

    data = public_keys_db[user_id]
    stored_key = data["key"].encode()
    stored_hash = data["hash"]

    recalculated_hash = hashlib.sha256(
        stored_key + STATIC_ENTRY.encode()
    ).hexdigest()
    return recalculated_hash == stored_hash


def create_access_token(data: dict):
    """Membuat JWT token untuk autentikasi multiuser"""
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def verify_token(credentials: HTTPAuthorizationCredentials):
    """Memverifikasi JWT token"""
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=ALGORITHM)
        return payload
    except JWTError:
        return None


# Muat data saat startup
load_keys_from_file()
load_messages_from_file()

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Endpoint untuk login atau mendapatkan token
@app.post("/login")
async def login(username: str = Form(...)):
    """Login endpoint untuk mendapatkan token JWT"""
    token = create_session(username)
    return {"access_token": token, "token_type": "bearer"}


@app.post("/sign-pdf")
async def sign_pdf(
    file: UploadFile = File(...),
    user_id: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Tandatangani PDF dengan digital signature"""
    # 1. Verifikasi token
    payload = verify_token(credentials)
    if not payload:
        return {"message": "Token tidak valid", "status": "failed"}
    
    # 2. Cek user ID cocok dengan token
    if payload.get("sub") != user_id:
        return {"message": "User ID tidak cocok dengan token", "status": "failed"}
    
    # 3. Baca file PDF
    contents = await file.read()
    
    # 4. Cek user ada di database
    if user_id not in public_keys_db:
        return {"message": "User tidak ditemukan", "status": "failed"}
    
    # 5. Buat signature info dengan static entry
    signature_info = {
        "signed_by": user_id,
        "timestamp": datetime.now().isoformat(),
        "document_hash": hashlib.sha256(contents).hexdigest(),
        "static_entry": STATIC_ENTRY
    }
    
    # 6. Simpan info signature dengan nama file yang unik
    signature_filename = f"signed_{user_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(signature_filename, "w") as f:
        json.dump(signature_info, f, indent=2)
    
    return {
        "message": f"PDF berhasil ditandatangani oleh {user_id}",
        "signature_info": signature_info,
        "signature_file": signature_filename,
        "status": "success"
    }


@app.post("/verify-pdf")
async def verify_pdf(
    file: UploadFile = File(...),
    user_id: str = Form(...),
    signature_file: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Verifikasi tandatangan PDF"""
    # 1. Verifikasi token
    payload = verify_token(credentials)
    if not payload:
        return {"message": "Token tidak valid", "status": "failed"}
    
    # 2. Cek user ada
    if user_id not in public_keys_db:
        return {"message": "User tidak ditemukan", "status": "failed"}
    
    # 3. Baca file PDF
    pdf_contents = await file.read()
    pdf_hash = hashlib.sha256(pdf_contents).hexdigest()
    
    # 4. Baca file signature
    try:
        with open(signature_file, "r") as f:
            signature_info = json.load(f)
        
        # 5. Verifikasi signature dengan static entry
        if signature_info.get("static_entry") != STATIC_ENTRY:
            return {
                "message": "Signature tidak valid (static entry mismatch)",
                "valid": False,
                "status": "failed"
            }
        
        # 6. Verifikasi document hash
        if signature_info["document_hash"] != pdf_hash:
            return {
                "message": "Document hash tidak cocok",
                "valid": False,
                "status": "failed"
            }
        
        # 7. Verifikasi user
        if signature_info["signed_by"] == user_id:
            return {
                "message": "Tanda tangan PDF VALID",
                "valid": True,
                "signed_by": user_id,
                "timestamp": signature_info["timestamp"],
                "status": "success"
            }
        else:
            return {
                "message": "Tanda tangan PDF INVALID (bukan dari user ini)",
                "valid": False,
                "status": "failed"
            }
    except FileNotFoundError:
        return {
            "message": "File tanda tangan tidak ditemukan",
            "valid": False,
            "status": "failed"
        }
    except json.JSONDecodeError:
        return {
            "message": "Format signature file tidak valid",
            "valid": False,
            "status": "failed"
        }


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "Security Service is running",
        "users_count": len(public_keys_db),
        "messages_count": sum(len(msgs) for msgs in message_queue.values()),
        "timestamp": datetime.now().isoformat()
    }


@app.get("/")
async def get_index() -> dict:
    """Root endpoint"""
    return {
        "message": "Hello world! Please visit http://localhost:8080/docs for API UI.",
        "service": "Security Service API",
        "version": "1.0.0",
        "users_registered": len(public_keys_db)
    }


@app.post("/upload-pdf")
async def upload_pdf(file: UploadFile = File(...)):
    """Upload PDF file"""
    fname = file.filename
    ctype = file.content_type
    
    try:
        contents = await file.read()
        # Simpan dengan nama unik berdasarkan timestamp
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"uploaded_{timestamp}_{fname}"
        
        with open(filename, "wb") as f:
            f.write(contents)
        
        # Hitung hash untuk integritas
        file_hash = hashlib.sha256(contents).hexdigest()
        
        return {
            "status": "File received",
            "filename": filename,
            "hash": file_hash,
            "size_bytes": len(contents)
        }
    except Exception as e:
        return {
            "message": f"error: {str(e)}",
            "status": "failed"
        }


@app.post("/store")
async def store_pubkey(
    user_id: str = Form(...),
    public_key_file: UploadFile = File(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    # Verifikasi token
    session_user = verify_session(credentials.credentials)
    if not session_user:
        return {"message": "Session tidak valid", "status": "failed"}
    
    if session_user != user_id:
        return {"message": "User ID tidak cocok dengan session", "status": "failed"}
    
    """Menyimpan public key user dengan verifikasi integritas"""
    
    try:
        # 1. Baca file public key
        contents = await public_key_file.read()

        # 2. Integrity check dengan static entry
        file_hash = hashlib.sha256(
            contents + STATIC_ENTRY.encode()
        ).hexdigest()

        # 3. Validasi format public key
        try:
            serialization.load_pem_public_key(contents)
        except Exception:
            return {
                "message": "Format public key tidak valid",
                "status": "failed"
            }

        # 4. Cek apakah user sudah terdaftar
        if user_id in public_keys_db:
            return {
                "message": "User sudah terdaftar",
                "status": "failed"
            }

        # 5. Simpan ke database (dengan static entry)
        public_keys_db[user_id] = {
            "key": contents.decode("utf-8"),
            "hash": file_hash,
            "static_entry": STATIC_ENTRY,
            "registered_at": datetime.now().isoformat()
        }

        # 6. Simpan ke file (persistensi)
        save_keys_to_file()

        return {
            "message": f"Public key untuk {user_id} berhasil disimpan",
            "user_id": user_id,
            "key_hash": file_hash,
            "users_count": len(public_keys_db),
            "status": "success"
        }

    except Exception as e:
        return {
            "message": f"Error: {str(e)}",
            "status": "failed"
        }


@app.post("/verify")
async def verify(
    user_id: str = Form(...),
    message: str = Form(...),
    signature_b64: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Memverifikasi signature digital"""
    # Verifikasi token
    payload = verify_token(credentials)
    if not payload:
        return {"message": "Token tidak valid", "valid": False, "status": "failed"}
    
    try:
        # 1. Verifikasi integritas public key
        if user_id not in public_keys_db:
            return {"message": "User tidak ditemukan", "valid": False}
        
        if not verify_public_key_integrity(user_id):
            return {"message": "Public key gagal integrity check", "valid": False}
        
        # 2. Ambil public key
        pub_key_pem = public_keys_db[user_id]["key"].encode()
        pub_key = serialization.load_pem_public_key(pub_key_pem)
        
        # 3. Gabungkan message dengan static entry untuk verifikasi
        message_with_static = message + STATIC_ENTRY
        
        # 4. Decode signature
        signature = base64.b64decode(signature_b64)
        
        # 5. Verifikasi signature dengan public key
        try:
            pub_key.verify(
                signature,
                message_with_static.encode(),
            )
            
            # 6. Hitung hash integritas untuk response
            signature_integrity_hash = hashlib.sha256(
                (message + signature_b64 + pub_key_pem.decode() + STATIC_ENTRY).encode()
            ).hexdigest()
            
            return {
                "message": "Signature VALID",
                "valid": True,
                "user_id": user_id,
                "signature_integrity_hash": signature_integrity_hash,
                "status": "success"
            }
            
        except InvalidSignature:
            return {
                "message": "Signature INVALID",
                "valid": False,
                "status": "failed"
            }
            
    except Exception as e:
        return {
            "message": f"Error: {str(e)}",
            "valid": False,
            "status": "failed"
        }


@app.post("/relay")
async def relay(
    sender_id: str = Form(...),
    receiver_id: str = Form(...),
    encrypted_message: str = Form(...),  # plaintext dari client
    signature_b64: str = Form(...),
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Mengirim pesan terenkripsi (Hybrid: AES + RSA) ke user lain"""

    # 1. Verifikasi token
    payload = verify_token(credentials)
    if not payload or payload.get("sub") != sender_id:
        return {"message": "Token tidak valid atau sender mismatch", "status": "failed"}

    # 2. Cek integritas public key sender
    if not verify_public_key_integrity(sender_id):
        return {"message": "Public key sender gagal integrity check", "status": "failed"}

    try:
        # 3. Verifikasi signature sender (Ed25519)
        try:
            sender_pubkey_pem = public_keys_db[sender_id]["key"].encode()
            sender_pubkey = serialization.load_pem_public_key(sender_pubkey_pem)

            data_to_verify = f"{sender_id}:{receiver_id}:{encrypted_message}{STATIC_ENTRY}"
            signature = base64.b64decode(signature_b64)

            sender_pubkey.verify(signature, data_to_verify.encode())

        except (InvalidSignature, KeyError):
            return {"message": "Signature invalid atau sender tidak terdaftar", "status": "failed"}

        # 4. Cek receiver
        if receiver_id not in public_keys_db:
            return {"message": "Penerima tidak terdaftar", "status": "failed"}

        # SIMETRIS: AES-256-GCM
        aesgcm = AESGCM.generate_key(bit_length=256)
        aes = AESGCM(aesgcm)
        nonce = os.urandom(12)

        ciphertext = aes.encrypt(
            nonce,
            encrypted_message.encode(),
            None
        )

        # ASIMETRIS: RSA-OAEP
        receiver_pubkey_pem = public_keys_db[receiver_id]["key"].encode()
        receiver_pubkey = serialization.load_pem_public_key(receiver_pubkey_pem)

        encrypted_aes_key = receiver_pubkey.encrypt(
            aesgcm,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # 5. Simpan ke message queue
        if receiver_id not in message_queue:
            message_queue[receiver_id] = []

        timestamp = datetime.now().isoformat()

        integrity_hash = hashlib.sha256(
            (
                sender_id
                + receiver_id
                + base64.b64encode(ciphertext).decode()
                + timestamp
                + STATIC_ENTRY
            ).encode()
        ).hexdigest()

        message_queue[receiver_id].append({
            "from": sender_id,
            "to": receiver_id,
            "ciphertext": base64.b64encode(ciphertext).decode(),
            "nonce": base64.b64encode(nonce).decode(),
            "encrypted_key": base64.b64encode(encrypted_aes_key).decode(),
            "timestamp": timestamp,
            "signature": signature_b64,
            "hash": integrity_hash,
            "static_entry": STATIC_ENTRY
        })

        save_messages_to_file()

        return {
            "message": "Pesan berhasil dikirim (AES + RSA)",
            "status": "relayed",
            "receiver": receiver_id,
            "timestamp": timestamp,
            "message_id": len(message_queue[receiver_id])
        }

    except Exception as e:
        return {"message": f"Error: {str(e)}", "status": "failed"}

@app.get("/messages/{user_id}")
async def get_messages(
    user_id: str,
    credentials: HTTPAuthorizationCredentials = Depends(security)
):
    """Ambil semua pesan yang ditujukan ke user_id"""
    # Verifikasi token
    payload = verify_token(credentials)
    if not payload or payload.get("sub") != user_id:
        return {"message": "Token tidak valid atau user ID tidak cocok", "messages": [], "count": 0}
    
    if user_id not in message_queue:
        return {
            "messages": [],
            "count": 0
        }
    
    messages = message_queue[user_id]
    
    # Verifikasi integritas setiap pesan
    verified_messages = []
    for msg in messages:
        # Recalculate hash dengan static entry
        recalculated_hash = hashlib.sha256(
            (msg["from"] + msg["to"] + msg["message"] + msg["timestamp"] + STATIC_ENTRY).encode()
        ).hexdigest()
        
        msg["integrity_valid"] = (recalculated_hash == msg["hash"])
        msg["static_entry_valid"] = (msg.get("static_entry") == STATIC_ENTRY)
        verified_messages.append(msg)
    
    # Kosongkan queue setelah diambil
    message_queue[user_id] = []
    save_messages_to_file()
    
    return {
        "messages": verified_messages,
        "count": len(verified_messages),
        "user_id": user_id
    }


@app.get("/users")
async def get_users(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Get list of registered users (for admin/monitoring)"""
    payload = verify_token(credentials)
    if not payload:
        return {"message": "Token tidak valid", "users": [], "count": 0}
    
    users_list = []
    for user_id, data in public_keys_db.items():
        users_list.append({
            "user_id": user_id,
            "registered_at": data.get("registered_at"),
            "key_hash": data.get("hash")[:16] + "..."  # Truncate for security
        })
    
    return {
        "users": users_list,
        "count": len(users_list),
        "status": "success"
    }

