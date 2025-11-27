from flask import Flask, render_template, request, jsonify
from esp_sim import ESPSimulator
from Crypto.Util.Padding import pad, unpad
import json

app = Flask(__name__)
esp = ESPSimulator()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/encrypt', methods=['POST'])
def encrypt():
    data = request.json
    message = data.get('message', '').encode('utf-8')
    esp_packet = esp.create_esp_packet(message)
    return jsonify({
        'spi': f"0x{esp_packet['header']['spi']:08x}",
        'sequence_number': esp_packet['header']['sequence_number'],
        'iv': esp_packet['header']['iv'],
        'encrypted_payload': esp_packet['encrypted_payload'],
        'hmac': esp_packet['hmac']
    })

@app.route('/decrypt', methods=['POST'])
def decrypt():
    data = request.json
    try:
        esp_packet = {
            'header': {
                'spi': int(data['spi'], 16),
                'sequence_number': int(data['sequence_number']),
                'iv': data['iv']
            },
            'encrypted_payload': data['encrypted_payload'],
            'hmac': data['hmac']
        }
        result = esp.process_esp_packet(esp_packet)
        return jsonify(result)
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)