import requests
import base64
import json
import hashlib
import time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

BASE_URL = "http://localhost:8080"

class SecurityServiceTester:
    def __init__(self):
        self.session = requests.Session()
        self.tokens = {}
        
    def print_step(self, step, description):
        print(f"STEP {step}: {description}")
    
    def test_health_check(self):
        """Test 1: Health Check"""
        self.print_step(1, "HEALTH CHECK")
        try:
            response = self.session.get(f"{BASE_URL}/health")
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return True
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def test_root_endpoint(self):
        """Test 2: Root Endpoint"""
        self.print_step(2, "ROOT ENDPOINT")
        try:
            response = self.session.get(f"{BASE_URL}/")
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return True
        except Exception as e:
            print(f"❌ Error: {e}")
            return False
    
    def test_login(self, username):
        """Test 3: Login dan dapatkan token"""
        self.print_step(3, f"LOGIN UNTUK USER: {username}")
        try:
            response = self.session.post(
                f"{BASE_URL}/login",
                data={"username": username}
            )
            print(f"Status Code: {response.status_code}")
            data = response.json()
            print(f"Token: {data['access_token'][:50]}...")
            self.tokens[username] = data['access_token']
            return True
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def get_auth_header(self, username):
        """Get authentication header"""
        if username in self.tokens:
            return {"Authorization": f"Bearer {self.tokens[username]}"}
        return {}
    
    def test_store_pubkey(self, user_id, pubkey_file):
        """Test 4: Store Public Key"""
        self.print_step(4, f"STORE PUBLIC KEY UNTUK: {user_id}")
        try:
            with open(pubkey_file, 'rb') as f:
                files = {'public_key_file': (pubkey_file, f, 'application/x-pem-file')}
                data = {'user_id': user_id}
                headers = self.get_auth_header(user_id)
                
                response = self.session.post(
                    f"{BASE_URL}/store",
                    files=files,
                    data=data,
                    headers=headers
                )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return response.status_code == 200
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def test_upload_pdf(self):
        """Test 5: Upload PDF"""
        self.print_step(5, "UPLOAD PDF")
        try:
            with open('sample.pdf', 'rb') as f:
                files = {'file': ('sample.pdf', f, 'application/pdf')}
                response = self.session.post(
                    f"{BASE_URL}/upload-pdf",
                    files=files
                )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return True
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def create_signature(self, private_key_file, message):
        """Buat signature untuk testing"""
        with open(private_key_file, 'rb') as f:
            private_key = serialization.load_pem_private_key(
                f.read(),
                password=None
            )
        
        # Tambah static entry sesuai dengan implementasi server
        message_with_static = message + "SECURITY_SERVICE_V1"
        signature = private_key.sign(message_with_static.encode())
        return base64.b64encode(signature).decode()
    
    def test_verify_signature(self, user_id, message, private_key_file):
        """Test 6: Verify Signature"""
        self.print_step(6, f"VERIFY SIGNATURE UNTUK: {user_id}")
        try:
            signature_b64 = self.create_signature(private_key_file, message)
            
            data = {
                'user_id': user_id,
                'message': message,
                'signature_b64': signature_b64
            }
            headers = self.get_auth_header(user_id)
            
            response = self.session.post(
                f"{BASE_URL}/verify",
                data=data,
                headers=headers
            )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return response.status_code == 200
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def test_sign_pdf(self, user_id):
        """Test 7: Sign PDF"""
        self.print_step(7, f"SIGN PDF OLEH: {user_id}")
        try:
            with open('sample.pdf', 'rb') as f:
                files = {'file': ('sample.pdf', f, 'application/pdf')}
                data = {'user_id': user_id}
                headers = self.get_auth_header(user_id)
                
                response = self.session.post(
                    f"{BASE_URL}/sign-pdf",
                    files=files,
                    data=data,
                    headers=headers
                )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            
            if response.status_code == 200:
                # Simpan nama file signature untuk testing verify
                result = response.json()
                self.signature_file = result.get('signature_file', '')
                return True
            return False
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def test_verify_pdf(self, user_id):
        """Test 8: Verify PDF Signature"""
        self.print_step(8, f"VERIFY PDF OLEH: {user_id}")
        try:
            with open('sample.pdf', 'rb') as f:
                files = {'file': ('sample.pdf', f, 'application/pdf')}
                data = {
                    'user_id': user_id,
                    'signature_file': self.signature_file
                }
                headers = self.get_auth_header(user_id)
                
                response = self.session.post(
                    f"{BASE_URL}/verify-pdf",
                    files=files,
                    data=data,
                    headers=headers
                )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return response.status_code == 200
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def test_relay_message(self, sender_id, receiver_id, private_key_file):
        """Test 9: Relay Message antar user (Hybrid Crypto)"""
        self.print_step(9, f"RELAY MESSAGE: {sender_id} -> {receiver_id}")

        try:
            plaintext_message = (
                "RAHASIA: Vegapunk menyembunyikan data Void Century "
                "di dalam laboratorium Egghead"
            )

            data_to_sign = f"{sender_id}:{receiver_id}:{plaintext_message}"

            signature_b64 = self.create_signature(
                private_key_file,
                data_to_sign
            )

            data = {
                "sender_id": sender_id,
                "receiver_id": receiver_id,
                "encrypted_message": plaintext_message,  # plaintext
                "signature_b64": signature_b64
            }

            headers = self.get_auth_header(sender_id)

            response = self.session.post(
                f"{BASE_URL}/relay",
                data=data,
                headers=headers
            )

            print(f"Status Code: {response.status_code}")
            print(f"Response: {json.dumps(response.json(), indent=2)}")

            return response.status_code == 200

        except Exception as e:
            print(f"Error: {e}")
            return False

    def test_get_messages(self, user_id):
        """Test 10: Get Messages untuk user"""
        self.print_step(10, f"GET MESSAGES UNTUK: {user_id}")

        try:
            headers = self.get_auth_header(user_id)
            response = self.session.get(
                f"{BASE_URL}/messages/{user_id}",
                headers=headers
            )

            print(f"Status Code: {response.status_code}")
            data = response.json()
            print(json.dumps(data, indent=2))

            # === VALIDASI STRUKTUR HYBRID MESSAGE ===
            for msg in data.get("messages", []):
                assert "ciphertext" in msg
                assert "nonce" in msg
                assert "encrypted_key" in msg
                assert msg.get("integrity_valid") is True
                assert msg.get("static_entry_valid") is True

            return response.status_code == 200

        except Exception as e:
            print(f"Error: {e}")
            return False

    def test_get_users(self):
        """Test 11: Get List of Users"""
        self.print_step(11, "GET LIST OF USERS")
        try:
            # Gunakan token user1 sebagai admin
            headers = self.get_auth_header("user1")
            response = self.session.get(
                f"{BASE_URL}/users",
                headers=headers
            )
            
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.json()}")
            return response.status_code == 200
        except Exception as e:
            print(f"Error: {e}")
            return False
    
    def run_all_tests(self):
        """Jalankan semua test secara berurutan"""
        print("MEMULAI TESTING SECURITY SERVICE API")
        
        results = {}
        
        # Test basic endpoints
        results['health_check'] = self.test_health_check()
        results['root_endpoint'] = self.test_root_endpoint()
        
        # Login untuk kedua user
        results['login_user1'] = self.test_login("user1")
        results['login_user2'] = self.test_login("user2")
        
        # Store public keys
        results['store_user1'] = self.test_store_pubkey("user1", "user1_public.pem")
        results['store_user2'] = self.test_store_pubkey("user2", "user2_public.pem")
        
        # Upload PDF
        results['upload_pdf'] = self.test_upload_pdf()
        
        # Verify signatures
        results['verify_user1'] = self.test_verify_signature(
            "user1", 
            "Hello, this is a test message from user1!",
            "user1_private.pem"
        )
        
        results['verify_user2'] = self.test_verify_signature(
            "user2",
            "Important: Quarterly report data",
            "user2_private.pem"
        )
        
        # PDF signing and verification
        results['sign_pdf_user1'] = self.test_sign_pdf("user1")
        results['verify_pdf_user1'] = self.test_verify_pdf("user1")
        
        # Message relay
        results['relay_user1_to_user2'] = self.test_relay_message(
            "user1", "user2", "user1_private.pem"
        )
        
        results['relay_user2_to_user1'] = self.test_relay_message(
            "user2", "user1", "user2_private.pem"
        )
        
        # Get messages
        results['get_messages_user1'] = self.test_get_messages("user1")
        results['get_messages_user2'] = self.test_get_messages("user2")
        
        # Get users list
        results['get_users'] = self.test_get_users()
        
        # Summary
        self.print_summary(results)
        
        return results
    
    def print_summary(self, results):
        print("RINGKASAN HASIL TESTING")
        
        total = len(results)
        passed = sum(results.values())
        failed = total - passed
        
        print(f"\nTotal Tes: {total}")
        print(f"Tes Berhasil: {passed}")
        print(f"Tes Gagal: {failed}")
        
        print("\nDetail Hasil:")
        for test_name, result in results.items():
            status = "Berhasil" if result else "gagal"
            print(f"  {status} - {test_name}")
        
        if passed == total:
            print("\n Semua Endpoint bekerja dengan benar")
        else:
            print(f"\nAda {failed} test yang gagal. Periksa error di atas.")

if __name__ == "__main__":
    time.sleep(3)
    
    tester = SecurityServiceTester()
    tester.run_all_tests()