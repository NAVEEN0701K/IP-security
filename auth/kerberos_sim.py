import json
import base64
import datetime
import hashlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

class KerberosSimulator:
    def __init__(self):
        # Key Distribution Center (KDC) database
        self.kdc_db = {
            'users': {
                'alice': 'password123',  # In real world, store hashed passwords
                'bob': 'securepass456'
            },
            'services': {
                'fileserver': 'fileserver_secret',
                'email': 'email_secret'
            },
            'tgs_secret': 'tgs_very_secret_key',
            'ticket_lifetime': 3600  # 1 hour
        }
        
        # Session keys storage (in memory, for demo purposes)
        self.session_keys = {}
    
    def _encrypt(self, data, key):
        """Simple encryption using AES"""
        if isinstance(data, dict):
            data = json.dumps(data).encode('utf-8')
        elif isinstance(data, str):
            data = data.encode('utf-8')
            
        # Generate a random IV
        iv = get_random_bytes(16)
        
        # Ensure key is 16, 24, or 32 bytes long
        key_hash = hashlib.sha256(key.encode()).digest()
        cipher = AES.new(key_hash, AES.MODE_CFB, iv)
        
        # Encrypt and prepend IV
        encrypted = iv + cipher.encrypt(data)
        return base64.b64encode(encrypted).decode('utf-8')
    
    def _decrypt(self, encrypted_data, key):
        """Simple decryption using AES"""
        encrypted_data = base64.b64decode(encrypted_data)
        iv = encrypted_data[:16]
        
        # Ensure key is 16, 24, or 32 bytes long
        key_hash = hashlib.sha256(key.encode()).digest()
        cipher = AES.new(key_hash, AES.MODE_CFB, iv)
        
        decrypted = cipher.decrypt(encrypted_data[16:]).decode('utf-8')
        try:
            return json.loads(decrypted)
        except:
            return decrypted
    
    def request_tgt(self, username, password):
        """Request a Ticket Granting Ticket (TGT) from the KDC"""
        # Verify user credentials
        if username not in self.kdc_db['users'] or self.kdc_db['users'][username] != password:
            return False, "Invalid credentials"
        
        # Generate a session key for TGS
        session_key = get_random_bytes(16).hex()
        
        # Create TGT (Ticket Granting Ticket)
        tgt = {
            'username': username,
            'session_key': session_key,
            'expires': (datetime.datetime.now() + 
                       datetime.timedelta(seconds=self.kdc_db['ticket_lifetime'])).isoformat(),
            'client_address': '127.0.0.1'  # In real implementation, get from request
        }
        
        # Encrypt TGT with TGS secret
        encrypted_tgt = self._encrypt(tgt, self.kdc_db['tgs_secret'])
        
        # Create response with session key and TGT
        response = {
            'session_key': session_key,
            'tgt': encrypted_tgt,
            'tgs_id': 'TGS_1',
            'lifetime': self.kdc_db['ticket_lifetime']
        }
        
        # Store session key for later use
        self.session_keys[session_key] = {
            'username': username,
            'expires': tgt['expires']
        }
        
        return True, response
    
    def request_service_ticket(self, tgt_enc, authenticator_enc, service_name):
        """Request a service ticket using TGT"""
        # Decrypt TGT
        try:
            tgt = self._decrypt(tgt_enc, self.kdc_db['tgs_secret'])
            
            # Check if TGT is expired
            if datetime.datetime.fromisoformat(tgt['expires']) < datetime.datetime.now():
                return False, "TGT has expired"
                
            # Get session key from TGT
            session_key = tgt['session_key']
            
            # Decrypt authenticator using session key
            authenticator = self._decrypt(authenticator_enc, session_key)
            
            # Verify authenticator
            if authenticator['username'] != tgt['username']:
                return False, "Invalid authenticator"
                
            # Check if service exists
            if service_name not in self.kdc_db['services']:
                return False, f"Service '{service_name}' not found"
            
            # Generate service session key
            service_session_key = get_random_bytes(16).hex()
            
            # Create service ticket
            service_ticket = {
                'username': tgt['username'],
                'service': service_name,
                'session_key': service_session_key,
                'expires': (datetime.datetime.now() + 
                           datetime.timedelta(seconds=self.kdc_db['ticket_lifetime'])).isoformat(),
                'client_address': '127.0.0.1'
            }
            
            # Encrypt service ticket with service's secret key
            service_secret = self.kdc_db['services'][service_name]
            encrypted_service_ticket = self._encrypt(service_ticket, service_secret)
            
            # Create response
            response = {
                'service': service_name,
                'service_session_key': service_session_key,
                'service_ticket': encrypted_service_ticket,
                'expires': service_ticket['expires']
            }
            
            # Encrypt response with session key
            encrypted_response = self._encrypt(response, session_key)
            
            return True, encrypted_response
            
        except Exception as e:
            return False, f"Error processing request: {str(e)}"

# Example usage
if __name__ == "__main__":
    kerberos = KerberosSimulator()
    
    # 1. Request TGT (Ticket Granting Ticket)
    print("1. Requesting TGT...")
    success, tgt_response = kerberos.request_tgt('alice', 'password123')
    if success:
        print("TGT obtained successfully!")
        print(f"TGT: {tgt_response['tgt'][:50]}...")
        
        # 2. Request service ticket using TGT
        print("\n2. Requesting service ticket for 'fileserver'...")
        # Create authenticator (in real app, this would be done by client)
        session_key = tgt_response['session_key']
        authenticator = {
            'username': 'alice',
            'timestamp': datetime.datetime.now().isoformat()
        }
        encrypted_authenticator = kerberos._encrypt(authenticator, session_key)
        
        # Request service ticket
        success, service_response = kerberos.request_service_ticket(
            tgt_response['tgt'], 
            encrypted_authenticator,
            'fileserver'
        )
        
        if success:
            print("Service ticket obtained successfully!")
            # Decrypt the service response
            decrypted_response = kerberos._decrypt(service_response, session_key)
            print(f"Service session key: {decrypted_response['service_session_key']}")
            print(f"Service ticket: {decrypted_response['service_ticket'][:50]}...")
        else:
            print(f"Failed to get service ticket: {service_response}")
    else:
        print(f"Failed to get TGT: {tgt_response}")
