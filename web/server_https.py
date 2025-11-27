from flask import Flask, jsonify, request
import ssl
import os
from datetime import datetime, timedelta
import json

app = Flask(__name__)

# In-memory data store (for demo purposes only)
data_store = {
    'secure_messages': []
}

@app.route('/')
def home():
    """Home route - provides basic info about the API"""
    return """
    <h1>Secure Web Server</h1>
    <p>This is a secure web server using Flask with HTTPS.</p>
    <p>Available endpoints:</p>
    <ul>
        <li>GET /secure-data - Get secure data (requires authentication)</li>
        <li>POST /secure-data - Add new secure data (requires authentication)</li>
    </ul>
    """

@app.route('/secure-data', methods=['GET'])
def get_secure_data():
    """Secure endpoint that requires authentication"""
    # In a real application, you would verify the JWT token here
    auth_header = request.headers.get('Authorization')
    
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({
            'error': 'Missing or invalid authorization token',
            'status': 'unauthorized',
            'timestamp': datetime.utcnow().isoformat()
        }), 401
    
    # In a real app, you would verify the token here
    # For this demo, we'll just check if it exists
    token = auth_header.split(' ')[1]
    
    return jsonify({
        'status': 'success',
        'data': data_store['secure_messages'],
        'timestamp': datetime.utcnow().isoformat(),
        'security_info': {
            'encryption': 'TLS 1.3',
            'authentication': 'Bearer Token',
            'integrity': 'SHA-256'
        }
    })

@app.route('/secure-data', methods=['POST'])
def add_secure_data():
    """Add new secure data (requires authentication)"""
    # Verify authentication
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith('Bearer '):
        return jsonify({
            'error': 'Missing or invalid authorization token',
            'status': 'unauthorized',
            'timestamp': datetime.utcnow().isoformat()
        }), 401
    
    # Get and validate request data
    try:
        data = request.get_json()
        if not data or 'message' not in data:
            return jsonify({
                'error': 'Missing message in request',
                'status': 'error',
                'timestamp': datetime.utcnow().isoformat()
            }), 400
        
        # Add message to data store
        message = {
            'id': len(data_store['secure_messages']) + 1,
            'message': data['message'],
            'created_at': datetime.utcnow().isoformat(),
            'created_by': 'demo_user'  # In real app, get from token
        }
        data_store['secure_messages'].append(message)
        
        return jsonify({
            'status': 'success',
            'message': 'Message added successfully',
            'data': message,
            'timestamp': datetime.utcnow().isoformat()
        }), 201
        
    except Exception as e:
        return jsonify({
            'error': str(e),
            'status': 'error',
            'timestamp': datetime.utcnow().isoformat()
        }), 500

def generate_self_signed_cert():
    """
    Generate a self-signed SSL certificate for development.
    Run this function to generate cert.pem and key.pem in the cert/ directory.
    """
    cert_dir = os.path.join(os.path.dirname(__file__), 'cert')
    os.makedirs(cert_dir, exist_ok=True)
    
    cert_path = os.path.join(cert_dir, 'cert.pem')
    key_path = os.path.join(cert_dir, 'key.pem')
    
    # Check if certs already exist
    if os.path.exists(cert_path) and os.path.exists(key_path):
        print("Certificate files already exist. Skipping generation.")
        return cert_path, key_path
    
    print("Generating self-signed certificate...")
    
    # Generate a private key
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    
    # Generate private key
    key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )
    
    # Generate self-signed certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, u"US"),
        x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, u"California"),
        x509.NameAttribute(NameOID.LOCALITY_NAME, u"San Francisco"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, u"Secure Web App"),
        x509.NameAttribute(NameOID.COMMON_NAME, u"localhost"),
    ])
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        key.public_key()
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        datetime.utcnow()
    ).not_valid_after(
        datetime.utcnow() + timedelta(days=365)
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(u"localhost")]),
        critical=False,
    ).sign(key, hashes.SHA256(), default_backend())
    
    # Write private key
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    
    # Write certificate
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    
    print(f"Certificate generated at {cert_path}")
    print(f"Private key generated at {key_path}")
    
    return cert_path, key_path

if __name__ == "__main__":
    # Generate self-signed certificate if it doesn't exist
    cert_path, key_path = generate_self_signed_cert()
    
    # Configure SSL context
    ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ssl_context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    
    # Run the Flask app with HTTPS
    print("Starting secure web server on https://localhost:5000")
    app.run(host='0.0.0.0', port=5000, ssl_context=ssl_context, debug=True)
