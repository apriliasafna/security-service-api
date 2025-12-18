# File dari sisi client 
# Lengkapi file ini dengan proses-proses pembuatan private, public key, pembuatan pesan rahasia
# TIPS: Untuk private, public key bisa dibuat di sini lalu disimpan dalam file
# sebelum mengakses laman Swagger API

from cryptography.hazmat.primitives.asymmetric import ec, padding, ed25519
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime
import base64
import os

# TODO: Lengkapi proses-proses pembuatan private dan public key
# untuk users yang disimulasikan

# 1. generate key pair
private_key = ed25519.Ed25519PrivateKey.generate()
public_key = private_key.public_key()
# TODO: Lengkapi proses-proses lain enkripsi simetrik (jika dibutuhkan)
# di mana pesan rahasia tersebut akan ditransmisikan
#
# Tulis code Anda di bawah ini
# Serialize ke format PEM
priv_key = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

pub_key = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
# Simpan ke file (sesuai tips di comment)
with open("client_private_key.pem", "wb") as f:
    f.write(priv_key)

with open("client_public_key.pem", "wb") as f:
    f.write(pub_key)

print("Private dan public key berhasil dibuat!")
print("   - client_private_key.pem (simpan dengan aman)")
print("   - client_public_key.pem (upload ke server via /store)")

# 2. ENKRIPSI SIMETRIK (AES)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

def buat_pesan_rahasia():
    """Membuat dan mengenkripsi pesan rahasia"""
    
    # Pesan rahasia yang akan dikirim
    pesan_rahasia = "Temuan baru: Lineage Factor dapat dimodifikasi dengan H2S"
    
    # Password untuk enkripsi simetrik
    password = "egghead_lab_2025"
    # Generate salt
    salt = os.urandom(16)
    
    # Derive key dari password
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit key untuk AES
        salt=salt,
        iterations=100000,
        backend=default_backend()
    )
    key = kdf.derive(password.encode())
    
    # Generate IV
    iv = os.urandom(16)
    # Enkripsi dengan AES CBC
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    
    # Tambah padding ke pesan
    pesan_bytes = pesan_rahasia.encode('utf-8')
    pad_length = 16 - (len(pesan_bytes) % 16)
    pesan_bytes_padded = pesan_bytes + bytes([pad_length] * pad_length)
    
    ciphertext = encryptor.update(pesan_bytes_padded) + encryptor.finalize()
    
    # Gabungkan salt + iv + ciphertext dan encode ke base64
    data_terenkripsi = salt + iv + ciphertext
    data_base64 = base64.b64encode(data_terenkripsi).decode('utf-8')
    
    # Simpan data terenkripsi ke file
    with open("pesan_terenkripsi.txt", "w") as f:
        f.write(data_base64)
    print(f"\n Pesan rahasia berhasil dibuat dan dienkripsi!")
    print(f"   Pesan asli: {pesan_rahasia}")
    print(f"   Password: {password}")
    print(f"   File tersimpan: pesan_terenkripsi.txt")
    
    return data_base64, password
# 3. FUNGSI TAMBAHAN: SIGN MESSAGE
def tanda_tangani_pesan(pesan: str):
    """Membuat tanda tangan digital untuk pesan"""
    # Load private key dari file
    with open("client_private_key.pem", "rb") as f:
        priv_key_data = f.read()
    
    priv_key = serialization.load_pem_private_key(
        priv_key_data,
        password=None
    )
     # Buat signature
    signature = priv_key.sign(pesan.encode('utf-8'))
    
    # Encode ke base64
    signature_b64 = base64.b64encode(signature).decode('utf-8')
    print(f"\n Signature berhasil dibuat!")
    print(f"   Pesan: {pesan}")
    print(f"   Signature (base64): {signature_b64[:50]}...")
    
    # Simpan signature ke file
    with open("signature.txt", "w") as f:
        f.write(signature_b64)
    
    return signature_b64
# 4. JALANKAN SEMUA PROSES
if __name__ == "__main__":
    print("\n" + "="*60)
    print("CLIENT - PUNK RECORDS SECURITY")
    print("="*60)
    
    # 1. Key pair sudah dibuat di atas (otomatis)
     # 2. Buat pesan rahasia terenkripsi
    pesan_terenkripsi, password = buat_pesan_rahasia()
    
    # 3. Tanda tangani pesan
    pesan_untuk_ditandatangani = "Data penelitian Vegapunk - confidential"
    signature = tanda_tangani_pesan(pesan_untuk_ditandatangani)
    
    print("\n" + "="*60)
    print("FILE YANG TERSIMPAN:")
    print("="*60)
    print("1. client_private_key.pem  - Private key (RAHASIA!)")
    print("2. client_public_key.pem   - Public key (upload ke server)")
    print("3. pesan_terenkripsi.txt   - Pesan terenkripsi AES")
    print("4. signature.txt           - Tanda tangan digital")
    print("\nSELANJUTNYA:")
    print("1. Upload client_public_key.pem ke server via /store")
    print("2. Test verifikasi dengan signature.txt via /verify")
    print("3. Kirim pesan_terenkripsi.txt via /relay")



