import pgpy
from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm, SymmetricKeyAlgorithm, CompressionAlgorithm
import datetime
import json

class PGPDemo:
    def __init__(self):
        self.private_key = None
        self.public_key = None
        self.key_id = None
        
    def generate_key_pair(self, user_id, passphrase=None):
        """
        Generate a new PGP key pair
        
        Args:
            user_id (str): User ID in format 'Name <email@example.com>'
            passphrase (str, optional): Passphrase to protect the private key
            
        Returns:
            tuple: (public_key, private_key) as armored ASCII strings
        """
        # Create a new key
        key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 4096)
        
        # Create a user ID
        uid = pgpy.PGPUID.new(user_id)
        
        # Add the user ID to the key
        key.add_uid(uid, 
                   hashes=[HashAlgorithm.SHA256],
                   ciphers=[SymmetricKeyAlgorithm.AES256],
                   compression=[CompressionAlgorithm.ZLIB],
                   keyid=key.keyid,
                   keyflags=KeyFlags.EncryptCommunication | KeyFlags.EncryptStorage)
        
        # Protect the private key with a passphrase if provided
        if passphrase:
            key.protect(passphrase, SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
        
        self.private_key = key
        self.public_key = key.pubkey
        self.key_id = key.fingerprint
        
        return str(key.pubkey), str(key)
    
    def encrypt_message(self, message, recipient_public_key_str):
        """
        Encrypt a message with the recipient's public key
        
        Args:
            message (str): The message to encrypt
            recipient_public_key_str (str): The recipient's public key in armored ASCII format
            
        Returns:
            str: Encrypted message in ASCII-armored format
        """
        # Load the recipient's public key
        recipient_key = pgpy.PGPKey()
        recipient_key.parse(recipient_public_key_str)
        
        # Create a new message
        msg = pgpy.PGPMessage.new(message)
        
        # Encrypt the message
        encrypted_msg = recipient_key.encrypt(msg)
        
        return str(encrypted_msg)
    
    def decrypt_message(self, encrypted_message, passphrase=None):
        """
        Decrypt a message with the private key
        
        Args:
            encrypted_message (str): The encrypted message in ASCII-armored format
            passphrase (str, optional): Passphrase to unlock the private key if protected
            
        Returns:
            str: Decrypted message
        """
        if not self.private_key:
            raise ValueError("No private key loaded")
        
        # Unlock the private key if it's protected
        if self.private_key.is_protected and passphrase:
            with self.private_key.unlock(passphrase):
                msg = pgpy.PGPMessage()
                msg.parse(encrypted_message)
                decrypted = self.private_key.decrypt(msg).message
                return decrypted
        else:
            msg = pgpy.PGPMessage()
            msg.parse(encrypted_message)
            decrypted = self.private_key.decrypt(msg).message
            return decrypted
    
    def sign_message(self, message, passphrase=None):
        """
        Sign a message with the private key
        
        Args:
            message (str): The message to sign
            passphrase (str, optional): Passphrase to unlock the private key if protected
            
        Returns:
            str: ASCII-armored signature
        """
        if not self.private_key:
            raise ValueError("No private key loaded")
        
        # Create a message object
        msg = pgpy.PGPMessage.new(message)
        
        # Sign the message
        if self.private_key.is_protected and passphrase:
            with self.private_key.unlock(passphrase):
                signature = self.private_key.sign(msg)
        else:
            signature = self.private_key.sign(msg)
        
        return str(signature)
    
    def verify_signature(self, message, signature_str, signer_public_key_str):
        """
        Verify a message signature with the signer's public key
        
        Args:
            message (str): The original message
            signature_str (str): The ASCII-armored signature
            signer_public_key_str (str): The signer's public key in ASCII-armored format
            
        Returns:
            bool: True if signature is valid, False otherwise
        """
        # Load the signer's public key
        signer_key = pgpy.PGPKey()
        signer_key.parse(signer_public_key_str)
        
        # Create message and signature objects
        msg = pgpy.PGPMessage.new(message)
        signature = pgpy.PGPSignature()
        signature.parse(signature_str)
        
        # Verify the signature
        verification = signer_key.verify(msg, signature)
        return bool(verification)


class DKIMSimulator:
    """A simple DKIM (DomainKeys Identified Mail) simulator"""
    
    @staticmethod
    def generate_domain_key(domain, selector="default", key_size=1024):
        """
        Generate a DKIM domain key pair
        
        Args:
            domain (str): The domain name
            selector (str): The DKIM selector
            key_size (int): Key size in bits
            
        Returns:
            dict: Contains public key, private key, and DNS record
        """
        from Crypto.PublicKey import RSA
        from base64 import b64encode
        
        # Generate RSA key pair
        key = RSA.generate(key_size)
        private_key = key.export_key().decode('utf-8')
        public_key = key.publickey().export_key().decode('utf-8')
        
        # Create DNS TXT record
        # In a real implementation, this would be added to your domain's DNS
        dns_record = f"{selector}._domainkey.{domain}"
        
        # Format the public key for DNS (simplified)
        # In a real implementation, you'd use the proper DKIM format
        dkim_public_key = b64encode(public_key.encode()).decode('utf-8')
        
        return {
            'private_key': private_key,
            'public_key': public_key,
            'dns_record': dns_record,
            'dkim_public_key': dkim_public_key,
            'selector': selector,
            'domain': domain
        }
    
    @staticmethod
    def sign_email(email_headers, email_body, private_key_str, selector, domain):
        """
        Simulate DKIM signing of an email
        
        Args:
            email_headers (dict): Email headers
            email_body (str): Email body
            private_key_str (str): Private key for signing
            selector (str): DKIM selector
            domain (str): Domain name
            
        Returns:
            dict: Email with DKIM signature
        """
        from Crypto.PublicKey import RSA
        from Crypto.Signature import pkcs1_15
        from Crypto.Hash import SHA256
        import base64
        import time
        
        # Prepare headers for signing (simplified)
        headers_to_sign = ['from', 'to', 'subject', 'date']
        headers_str = ""
        
        for header in headers_to_sign:
            if header in email_headers:
                headers_str += f"{header}: {email_headers[header]}\r\n"
        
        # Add DKIM-Signature header (without the signature yet)
        timestamp = int(time.time())
        dkim_header = (
            f"v=1; a=rsa-sha256; c=relaxed/relaxed; "
            f"d={domain}; s={selector}; t={timestamp}; "
            f"h={' '.join(headers_to_sign)}; "
            f"bh=; "  # Body hash would go here in a real implementation
            f"b="
        )
        
        # Add the DKIM-Signature header to the headers string
        headers_str += f"dkim-signature: {dkim_header}\r\n"
        
        # Sign the headers (in a real implementation, you'd also hash the body)
        key = RSA.import_key(private_key_str)
        h = SHA256.new(headers_str.encode('utf-8'))
        signature = pkcs1_15.new(key).sign(h)
        signature_b64 = base64.b64encode(signature).decode('utf-8')
        
        # Add the signature to the DKIM header
        email_headers['DKIM-Signature'] = dkim_header + signature_b64
        
        # Build the final email
        email = ""
        for key, value in email_headers.items():
            email += f"{key}: {value}\r\n"
        email += "\r\n" + email_body
        
        return {
            'raw_email': email,
            'headers': email_headers,
            'body': email_body,
            'signature': signature_b64
        }
    
    @staticmethod
    def verify_email(email, dns_records):
        """
        Simulate DKIM verification of an email
        
        Args:
            email (dict): The email with headers and body
            dns_records (dict): Simulated DNS records (domain -> public key)
            
        Returns:
            dict: Verification result
        """
        # In a real implementation, this would extract the domain and selector
        # from the DKIM-Signature header and look up the public key in DNS
        
        # For this simulation, we'll just check if we have a matching public key
        # and if the signature is valid (simplified)
        
        domain = email['headers'].get('from', '').split('@')[-1].strip('>')
        
        if domain not in dns_records:
            return {
                'verified': False,
                'reason': f"No DKIM record found for domain: {domain}"
            }
        
        # In a real implementation, we would verify the signature here
        # For this simulation, we'll just return a success if we found the domain
        
        return {
            'verified': True,
            'domain': domain,
            'selector': 'default',
            'timestamp': int(time.time())
        }


# Example usage
if __name__ == "__main__":
    print("=== PGP Encryption Demo ===")
    
    # Initialize PGP
    pgp = PGPDemo()
    
    # Generate a key pair for Alice
    print("\nGenerating PGP key pair for Alice...")
    alice_pub, alice_priv = pgp.generate_key_pair("Alice <alice@example.com>", "alice_passphrase")
    print(f"Alice's public key (first 100 chars): {alice_pub[:100]}...")
    
    # Encrypt a message to Alice
    print("\nEncrypting a message for Alice...")
    message = "This is a secret message for Alice!"
    encrypted_msg = pgp.encrypt_message(message, alice_pub)
    print(f"Encrypted message (first 100 chars): {encrypted_msg[:100]}...")
    
    # Decrypt the message (as Alice would)
    print("\nDecrypting the message as Alice...")
    pgp.private_key = pgpy.PGPKey()
    pgp.private_key.parse(alice_priv)
    decrypted_msg = pgp.decrypt_message(encrypted_msg, "alice_passphrase")
    print(f"Decrypted message: {decrypted_msg}")
    
    # Sign a message
    print("\nSigning a message with Alice's private key...")
    message_to_sign = "This message is signed by Alice."
    signature = pgp.sign_message(message_to_sign, "alice_passphrase")
    print(f"Signature (first 100 chars): {signature[:100]}...")
    
    # Verify the signature
    print("\nVerifying the signature with Alice's public key...")
    is_valid = pgp.verify_signature(message_to_sign, signature, alice_pub)
    print(f"Signature valid: {is_valid}")
    
    # DKIM Simulation
    print("\n=== DKIM Simulation ===")
    dkim = DKIMSimulator()
    
    # Generate a domain key
    print("\nGenerating DKIM domain key...")
    domain_info = dkim.generate_domain_key("example.com")
    print(f"DNS TXT record to add: {domain_info['dns_record']}")
    
    # Simulate sending an email with DKIM signature
    print("\nSigning an email with DKIM...")
    email_headers = {
        'From': 'sender@example.com',
        'To': 'recipient@example.com',
        'Subject': 'Test DKIM Signed Email',
        'Date': 'Thu, 22 Nov 2024 12:00:00 +0000'
    }
    email_body = "This is a test email with DKIM signature."
    
    signed_email = dkim.sign_email(
        email_headers,
        email_body,
        domain_info['private_key'],
        domain_info['selector'],
        domain_info['domain']
    )
    
    print(f"Signed email headers:")
    for key, value in signed_email['headers'].items():
        if key.lower() == 'dkim-signature':
            print(f"  {key}: {value[:50]}...")
        else:
            print(f"  {key}: {value}")
    
    # Simulate verifying the DKIM signature
    print("\nVerifying DKIM signature...")
    # In a real implementation, this would query DNS for the public key
    dns_records = {
        'example.com': domain_info['public_key']
    }
    
    verification = dkim.verify_email(signed_email, dns_records)
    print(f"DKIM verification result: {verification['verified']}")
    if not verification['verified']:
        print(f"Reason: {verification.get('reason', 'Unknown error')}")
