from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
import os

def generate_key_pair(user_id):
    """Generate key pair untuk user tertentu"""
    print(f"\n🔐 Membuat key pair untuk: {user_id}")
    
    # Generate private key
    private_key = ed25519.Ed25519PrivateKey.generate()
    
    # Simpan private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    private_filename = f"{user_id}_private.pem"
    with open(private_filename, "wb") as f:
        f.write(private_pem)
    print(f"✅ Private key disimpan: {private_filename}")
    
    # Generate public key dari private key
    public_key = private_key.public_key()
    
    # Simpan public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    public_filename = f"{user_id}_public.pem"
    with open(public_filename, "wb") as f:
        f.write(public_pem)
    print(f"✅ Public key disimpan: {public_filename}")
    
    # Tampilkan info
    print(f"📋 Key size: Ed25519 (256-bit)")
    print(f"📋 Key format: PEM")
    
    return private_filename, public_filename

def display_key_info(filename):
    """Tampilkan info tentang key"""
    print(f"\n📄 Informasi file: {filename}")
    with open(filename, "r") as f:
        content = f.read()
        lines = content.strip().split('\n')
        if len(lines) >= 2:
            print(f"   Header: {lines[0]}")
            print(f"   Key length: {len(lines[1])} karakter base64")
        print(f"   Total size: {len(content)} bytes")

def main():
    print("=" * 60)
    print("🔑 GENERATOR KEY PAIR UNTUK TESTING SECURITY SERVICE")
    print("=" * 60)
    
    # Buat directory jika belum ada
    os.makedirs("keys", exist_ok=True)
    
    # Generate untuk user1 dan user2
    users = ["user1", "user2"]
    
    for user in users:
        private_file, public_file = generate_key_pair(user)
        display_key_info(private_file)
        display_key_info(public_file)
    
    # Buat juga untuk "client" jika diperlukan
    print("\n🔐 Membuat key pair tambahan untuk: client")
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    
    # Simpan client_private.pem
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    with open("client_private.pem", "wb") as f:
        f.write(private_pem)
    print("✅ client_private.pem dibuat")
    
    # Jika kamu sudah punya client_public_key.pem, kita backup dulu
    if os.path.exists("client_public_key.pem"):
        import shutil
        shutil.copy2("client_public_key.pem", "client_public_key.pem.backup")
        print("⚠️  client_public_key.pem lama di-backup")
    
    # Simpan public key dengan nama yang sama
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    with open("client_public_key.pem", "wb") as f:
        f.write(public_pem)
    print("✅ client_public_key.pem dibuat/updated")
    
    print("\n" + "=" * 60)
    print("🎯 KEY PAIRS YANG TELAH DIBUAT:")
    print("=" * 60)
    
    files = [
        "user1_private.pem",
        "user1_public.pem", 
        "user2_private.pem",
        "user2_public.pem",
        "client_private.pem",
        "client_public_key.pem"
    ]
    
    for file in files:
        if os.path.exists(file):
            size = os.path.getsize(file)
            print(f"✅ {file} ({size} bytes)")
        else:
            print(f"❌ {file} (tidak ditemukan)")
    
    print("\n📝 CATATAN PENTING:")
    print("1. Private keys HARUS dijaga kerahasiaannya")
    print("2. Public keys bisa dibagikan ke server")
    print("3. Untuk testing, gunakan user1 dan user2")
    print("4. Key format: Ed25519 (curve25519)")

if __name__ == "__main__":
    main()