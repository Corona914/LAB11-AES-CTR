import os
import sys
import base64
import argparse
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

# Tamaño de chunk para procesar archivos grandes (1 MB por chunk)
CHUNK_SIZE = 1024 * 1024


def generar_clave_aes(bits=256):
    if bits not in [128, 192, 256]:
        raise ValueError("Los bits deben ser 128, 192 o 256")
    return os.urandom(bits // 8)


def guardar_clave(clave, ruta):
    with open(ruta, 'w') as f:
        f.write(base64.b64encode(clave).decode())


def cargar_clave(ruta):
    with open(ruta, 'r') as f:
        return base64.b64decode(f.read().strip())


def cifrar_archivo(ruta_entrada, ruta_salida, clave):
    """
    Cifra cualquier tipo de archivo (texto, PDF, DOCX, imágenes, etc.)
    usando AES-CTR. El archivo de salida es el nonce + ciphertext,
    todo codificado en base64.
    Procesa el archivo en chunks para soportar archivos de cualquier tamaño.
    """
    # El nonce se genera una sola vez de forma aleatoria (16 bytes = 128 bits)
    nonce = os.urandom(16)

    cifrador = Cipher(
        algorithms.AES(clave),
        modes.CTR(nonce),
        backend=default_backend()
    )
    encriptador = cifrador.encryptor()

    # Acumulamos nonce + ciphertext en un buffer para codificar en base64 al final.
    # Para archivos muy grandes se podría escribir en streaming base64,
    # pero este enfoque es compatible con la mayoría de casos de uso del lab.
    datos_cifrados_completos = bytearray()

    with open(ruta_entrada, 'rb') as f_in:
        while True:
            chunk = f_in.read(CHUNK_SIZE)
            if not chunk:
                break
            datos_cifrados_completos.extend(encriptador.update(chunk))

    datos_cifrados_completos.extend(encriptador.finalize())

    # Preparamos el payload: nonce (16 bytes) || ciphertext
    payload = nonce + bytes(datos_cifrados_completos)

    # Guardamos el payload codificado en base64
    with open(ruta_salida, 'w') as f_out:
        f_out.write(base64.b64encode(payload).decode())

    bits = len(clave) * 8
    print(f"[AES-{bits} CTR] Cifrado exitoso")
    print(f"Clave utilizada (base64):    {base64.b64encode(clave).decode()}")
    print(f"IV/Nonce utilizado (base64): {base64.b64encode(nonce).decode()}")
    print(f"Archivo cifrado guardado en: {ruta_salida}  (formato: base64)")


def descifrar_archivo(ruta_entrada, ruta_salida, clave):
    """
    Descifra un archivo cifrado con cifrar_archivo().
    Lee el base64, extrae el nonce de los primeros 16 bytes
    y descifra el resto en chunks.
    Reconstruye el archivo original en su formato binario original.
    """
    # Leemos el contenido base64 y decodificamos
    with open(ruta_entrada, 'r') as f_in:
        payload = base64.b64decode(f_in.read().strip())

    # Los primeros 16 bytes son el nonce; el resto es el ciphertext
    nonce = payload[:16]
    datos_cifrados = payload[16:]

    cifrador = Cipher(
        algorithms.AES(clave),
        modes.CTR(nonce),
        backend=default_backend()
    )
    desencriptador = cifrador.decryptor()

    with open(ruta_salida, 'wb') as f_out:
        # Procesamos el ciphertext en chunks
        offset = 0
        while offset < len(datos_cifrados):
            chunk = datos_cifrados[offset:offset + CHUNK_SIZE]
            f_out.write(desencriptador.update(chunk))
            offset += CHUNK_SIZE
        f_out.write(desencriptador.finalize())

    bits = len(clave) * 8
    print(f"[AES-{bits} CTR] Descifrado exitoso")
    print(f"Clave utilizada (base64):    {base64.b64encode(clave).decode()}")
    print(f"IV/Nonce utilizado (base64): {base64.b64encode(nonce).decode()}")
    print(f"Archivo descifrado guardado en: {ruta_salida}")


def main():
    parser = argparse.ArgumentParser(
        description="AES-CTR: cifrado y descifrado de archivos de cualquier tipo"
    )
    subparsers = parser.add_subparsers(dest="comando", required=True)

    # --- genkey ---
    p_gen = subparsers.add_parser("genkey", help="Genera una clave AES aleatoria")
    p_gen.add_argument("--bits", type=int, choices=[128, 192, 256], default=256,
                       help="Tamaño de la clave en bits (default: 256)")
    p_gen.add_argument("--out", type=str, default="clave.key",
                       help="Archivo donde guardar la clave (default: clave.key)")

    # --- encrypt ---
    p_enc = subparsers.add_parser("encrypt", help="Cifra un archivo")
    p_enc.add_argument("entrada", help="Ruta del archivo a cifrar (cualquier tipo)")
    p_enc.add_argument("salida", help="Ruta del archivo de salida cifrado (.enc)")

    key_group = p_enc.add_mutually_exclusive_group(required=True)
    key_group.add_argument("--keyfile", type=str,
                           help="Archivo con la clave en base64")
    key_group.add_argument("--bits", type=int, choices=[128, 192, 256],
                           help="Genera una nueva clave del tamaño indicado")
    p_enc.add_argument("--out-key", type=str, default=None,
                       help="Archivo donde guardar la clave generada (solo con --bits; default: clave.key)")

    # --- decrypt ---
    p_dec = subparsers.add_parser("decrypt", help="Descifra un archivo cifrado")
    p_dec.add_argument("entrada", help="Ruta del archivo cifrado (.enc)")
    p_dec.add_argument("salida", help="Ruta del archivo de salida descifrado")
    p_dec.add_argument("--keyfile", type=str, required=True,
                       help="Archivo con la clave en base64 utilizada al cifrar")

    args = parser.parse_args()

    # ── genkey ──────────────────────────────────────────────
    if args.comando == "genkey":
        clave = generar_clave_aes(args.bits)
        guardar_clave(clave, args.out)
        print(f"Clave AES-{args.bits} generada (base64): {base64.b64encode(clave).decode()}")
        print(f"Clave guardada en: {args.out}")

    # ── encrypt ─────────────────────────────────────────────
    elif args.comando == "encrypt":
        if args.keyfile:
            clave = cargar_clave(args.keyfile)
            bits = len(clave) * 8
            if bits not in [128, 192, 256]:
                print("Error: la clave del archivo no corresponde a 128, 192 o 256 bits.")
                sys.exit(1)
            print(f"Usando clave desde archivo (AES-{bits}): {args.keyfile}")
        else:
            clave = generar_clave_aes(args.bits)
            ruta_key = args.out_key if args.out_key else "clave.key"
            guardar_clave(clave, ruta_key)
            print(f"Clave AES-{args.bits} generada y guardada en: {ruta_key}")

        cifrar_archivo(args.entrada, args.salida, clave)

    # ── decrypt ─────────────────────────────────────────────
    elif args.comando == "decrypt":
        clave = cargar_clave(args.keyfile)
        bits = len(clave) * 8
        if bits not in [128, 192, 256]:
            print("Error: la clave del archivo no corresponde a 128, 192 o 256 bits.")
            sys.exit(1)
        print(f"Usando clave desde archivo (AES-{bits}): {args.keyfile}")
        descifrar_archivo(args.entrada, args.salida, clave)


if __name__ == "__main__":
    main()