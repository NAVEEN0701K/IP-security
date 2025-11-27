import os
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
import json
import base64

class RSALogin:
    def __init__(self):
        self.users = {
            'alice': {
                'password': 'password123',  # In real world, store hashed passwords
                'public_key': None,
                'private_key': None
            }
        }
        self._generate_key_pairs()
    
    def _generate_key_pairs(self):
        """Generate RSA key pairs for all users"""
        for username in self.users:
            key = RSA.generate(2048)
            self.users[username]['private_key'] = key.export_key().decode('utf-8')
            self.users[username]['public_key'] = key.publickey().export_key().decode('utf-8')
    
    def get_public_key(self, username):
        """Retrieve public key for a user"""
        return self.users.get(username, {}).get('public_key')
    
    def login(self, username, encrypted_password):
        """
        Attempt to log in with username and encrypted password
        Returns (success, token) where token is a JSON Web Token if successful
        """
        user = self.users.get(username)
        if not user:
            return False, "User not found"
        
        try:
            # Decrypt the password using the user's private key
            private_key = RSA.import_key(user['private_key'])
            cipher = PKCS1_OAEP.new(private_key)
            decrypted = cipher.decrypt(base64.b64decode(encrypted_password)).decode('utf-8')
            
            if decrypted == user['password']:
                # In a real implementation, generate a proper JWT token
                token = {
                    'username': username,
                    'auth': 'success',
                    'message': 'Login successful'
                }
                return True, json.dumps(token)
            else:
                return False, "Invalid credentials"
                
        except Exception as e:
            return False, f"Authentication error: {str(e)}"

# Example usage
if __name__ == "__main__":
    auth = RSALogin()
    
    # Get public key for client-side encryption
    public_key = auth.get_public_key('alice')
    print(f"Public Key for alice: {public_key[:50]}...")
    
    # Simulate client-side encryption (in a real app, this would be on the client)
    recipient_key = RSA.import_key(public_key)
    cipher = PKCS1_OAEP.new(recipient_key)
    encrypted = base64.b64encode(cipher.encrypt(b'password123')).decode('utf-8')
    
    # Attempt login
    success, token = auth.login('alice', encrypted)
    print(f"Login successful: {success}")
    print(f"Token: {token}")
