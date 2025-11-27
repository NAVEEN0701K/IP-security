# Create the ipsec directory if it doesn't exist
if (-not (Test-Path -Path "ipsec")) {
    New-Item -ItemType Directory -Path "ipsec" | Out-Null
}

# Create __init__.py
@"
# This file makes the ipsec directory a Python package
"@ | Out-File -FilePath "ipsec\__init__.py" -Encoding utf8

# Create esp_sim.py
@"
import hashlib
import hmac
import json
from datetime import datetime
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

class ESPSimulator:
    def __init__(self, spi=None, encryption_key=None, auth_key=None):
        self.spi = spi if spi else int.from_bytes(get_random_bytes(4), 'big')
        self.sequence_number = 0
        self.encryption_key = encryption_key if encryption_key else get_random_bytes(32)
        self.auth_key = auth_key if auth_key else get_random_bytes(32)
        self.iv = get_random_bytes(16)
    
    def encrypt_payload(self, payload):
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, self.iv)
        return cipher.encrypt(pad(payload, AES.block_size))
    
    def decrypt_payload(self, encrypted_payload):
        cipher = AES.new(self.encryption_key, AES.MODE_CBC, self.iv)
        return unpad(cipher.decrypt(encrypted_payload), AES.block_size)
    
    def calculate_hmac(self, data):
        h = hmac.new(self.auth_key, digestmod=hashlib.sha256)
        h.update(data)
        return h.digest()
    
    def create_esp_packet(self, payload):
        self.sequence_number += 1
        encrypted_payload = self.encrypt_payload(payload)
        esp_packet = {
            'header': {
                'spi': self.spi,
                'sequence_number': self.sequence_number,
                'iv': self.iv.hex()
            },
            'encrypted_payload': encrypted_payload.hex(),
            'hmac': self.calculate_hmac(encrypted_payload).hex()
        }
        return esp_packet
    
    def process_esp_packet(self, esp_packet):
        try:
            encrypted_payload = bytes.fromhex(esp_packet['encrypted_payload'])
            received_hmac = bytes.fromhex(esp_packet['hmac'])
            expected_hmac = self.calculate_hmac(encrypted_payload)
            if not hmac.compare_digest(received_hmac, expected_hmac):
                return {'status': 'error', 'message': 'HMAC verification failed'}
            decrypted_payload = self.decrypt_payload(encrypted_payload)
            return {
                'status': 'success',
                'decrypted_payload': decrypted_payload.decode('utf-8'),
                'spi': esp_packet['header']['spi'],
                'sequence_number': esp_packet['header']['sequence_number']
            }
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
"@ | Out-File -FilePath "ipsec\esp_sim.py" -Encoding utf8

# Create demo.py
@"
from esp_sim import ESPSimulator

def main():
    print(\"=== IPsec ESP Simulation Demo ===\")
    esp = ESPSimulator()
    message = b\"This is a secret message to be encrypted with ESP!\"
    print(f\"\\nOriginal message: {message.decode('utf-8')}\")
    
    # Create ESP packet
    print(\"\\nCreating ESP packet...\")
    esp_packet = esp.create_esp_packet(message)
    print(\"ESP Packet created successfully!\")
    print(f\"SPI: 0x{esp_packet['header']['spi']:08x}\")
    print(f\"Sequence Number: {esp_packet['header']['sequence_number']}\")
    print(f\"IV: {esp_packet['header']['iv']}\")
    print(f\"Encrypted Payload: {esp_packet['encrypted_payload'][:64]}...\")
    print(f\"HMAC: {esp_packet['hmac'][:32]}...\")
    
    # Process ESP packet
    print(\"\\nProcessing ESP packet...\")
    result = esp.process_esp_packet(esp_packet)
    
    if result['status'] == 'success':
        print(\"ESP packet processed successfully!\")
        print(f\"Decrypted payload: {result['decrypted_payload']}\")
    else:
        print(f\"Error: {result['message']}\")

if __name__ == \"__main__\":
    main()
"@ | Out-File -FilePath "ipsec\demo.py" -Encoding utf8

Write-Host "Files created successfully!"