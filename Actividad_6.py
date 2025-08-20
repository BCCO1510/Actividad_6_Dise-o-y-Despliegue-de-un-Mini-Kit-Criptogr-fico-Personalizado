# ===========================================================
# Mini Kit Criptográfico – Soluciones de Seguridad Mail S.A.S 
# ===========================================================

import os
import hashlib

# -----------------------------------------------------------
# Instalamos la librería cryptography (si no está instalada)
# -----------------------------------------------------------
'pip install cryptography'

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes


# -----------------------------------------------------------
# Contexto descriptivo
# -----------------------------------------------------------

contexto = """
Empresa: Soluciones de Seguridad Mail S.A.S 

Objetivo del mini kit:
- Verificar integridad de archivos críticos mediante hash.
- Generar claves pública/privada para cifrar información.
- Simular envío seguro por SSH de archivos.
- Cifrar un mensaje (correo) utilizando la clave pública del destinatario.
"""
print(contexto)


# -----------------------------------------------------------
# 1. Función para calcular hash SHA-256 o SHA-512
# -----------------------------------------------------------

def calcular_hash(ruta_archivo, algoritmo='sha256'):
    with open(ruta_archivo, 'rb') as f:
        content = f.read()
    if algoritmo == 'sha256':
        return hashlib.sha256(content).hexdigest()
    return hashlib.sha512(content).hexdigest()


# Ruta del archivo crítico (sube un archivo y coloca su nombre aquí)
archivo_critico = 'archivo_critico.txt'

# Calculamos hash original
hash_original = calcular_hash(archivo_critico, 'sha256')
print("Hash original:", hash_original)


# -----------------------------------------------------------
# 2. Verificación de integridad del archivo
# -----------------------------------------------------------

hash_verificacion = calcular_hash(archivo_critico, 'sha256')

if hash_verificacion == hash_original:
    print("Integridad verificada (el archivo no fue modificado)")
else:
    print("El archivo ha sido modificado")


# -----------------------------------------------------------
# 3. Generación de claves RSA (pública y privada)
# -----------------------------------------------------------

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)
public_key = private_key.public_key()

# Guardamos las claves en archivos .pem
with open("private_key.pem", "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))

with open("public_key.pem", "wb") as f:
    f.write(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ))

print("Claves RSA generadas y guardadas (private_key.pem / public_key.pem)")


# -----------------------------------------------------------
# 4. Simulación de envío seguro (estilo SSH)
# -----------------------------------------------------------

def enviar_archivo_ssh_simulado(origen, destino, usuario="admin", host="192.168.1.10"):
    comando = f"scp {origen} {usuario}@{host}:{destino}"
    print("Simulación de envío seguro:")
    print(comando)

# Ejemplo
enviar_archivo_ssh_simulado("archivo_critico.txt", "/home/admin")


# -----------------------------------------------------------
# 5. Cifrado asimétrico de un texto tipo “correo”
# -----------------------------------------------------------

mensaje = b"Estimado cliente, adjunto el informe financiero. Saludos, SecureMail Solutions."
ciphertext = public_key.encrypt(
    mensaje,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

with open("correo_cifrado.txt", "wb") as f:
    f.write(ciphertext)

print("Mensaje cifrado y guardado como 'correo_cifrado.txt'")


# -----------------------------------------------------------
# (Opcional) Descifrado del mensaje con la clave privada
# -----------------------------------------------------------

texto_descifrado = private_key.decrypt(
    ciphertext,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)
print("Mensaje descifrado:", texto_descifrado.decode())