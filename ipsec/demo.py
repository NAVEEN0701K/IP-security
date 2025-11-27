from esp_sim import ESPSimulator
from Crypto.Util.Padding import pad

def main():
    print("=== IPsec ESP Simulation Demo ===")
    esp = ESPSimulator()
    message = b"This is a secret message to be encrypted with ESP!"
    print(f"\nOriginal message: {message.decode('utf-8')}")
    
    # Create ESP packet
    print("\nCreating ESP packet...")
    esp_packet = esp.create_esp_packet(message)
    print("ESP Packet created successfully!")
    print(f"SPI: 0x{esp_packet['header']['spi']:08x}")
    print(f"Sequence Number: {esp_packet['header']['sequence_number']}")
    print(f"IV: {esp_packet['header']['iv']}")
    print(f"Encrypted Payload: {esp_packet['encrypted_payload'][:64]}...")
    print(f"HMAC: {esp_packet['hmac'][:32]}...")
    
    # Process ESP packet
    print("\nProcessing ESP packet...")
    result = esp.process_esp_packet(esp_packet)
    
    if result['status'] == 'success':
        print("ESP packet processed successfully!")
        print(f"Decrypted payload: {result['decrypted_payload']}")
    else:
        print(f"Error: {result['message']}")

if __name__ == "__main__":
    main()
