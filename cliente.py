import requests
import socket
import hashlib
import os
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
import hmac
import traceback

def recv_with_length(sock) -> bytes:
    tamanho_bytes = sock.recv(4)
    if len(tamanho_bytes) < 4:
        raise ConnectionError("Conexão interrompida durante recebimento")

    tamanho = int.from_bytes(tamanho_bytes, 'big')
    dados = b""
    while len(dados) < tamanho:
        pacote = sock.recv(tamanho - len(dados))
        if not pacote:
            raise ConnectionError("Conexão fechada antes de receber todos os dados")
        dados += pacote
    return dados

def send_with_length(sock, data: bytes):
    tamanho = len(data)
    sock.sendall(tamanho.to_bytes(4, 'big'))
    sock.sendall(data)

ecdsa_chave_privada = None
ecdsa_chave_publica = None
ecdsa_chave_publica_bytes = b"..."

username_cl = "seu_username_github"
username_bytes = username_cl.encode("utf-8")

HOST = "127.0.0.1"
PORT = 50000

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    print("Conectado ao servidor")

    parametro_dh_sv_bytes = recv_with_length(s)
    dh_chave_publica_sv_bytes = recv_with_length(s)
    ecdsa_chave_publica_sv_bytes = recv_with_length(s)
    assinatura_sv = recv_with_length(s)
    username_sv_bytes = recv_with_length(s)
    print("Dados do servidor recebidos")

    parametro_dh_sv = serialization.load_pem_parameters(parametro_dh_sv_bytes)
    dh_chave_publica_sv = serialization.load_pem_public_key(dh_chave_publica_sv_bytes)

    username_sv = username_sv_bytes.decode()
    print("Buscando chave pública ECDSA do servidor:", username_sv)

    url_chave_publico_github = f"https://github.com/{username_sv}.keys"
    resp = requests.get(url_chave_publico_github)

    if resp.status_code != 200:
        raise ValueError(f"Erro ao obter chave pública de {username_sv} no GitHub")

    linha_chave = resp.text.strip().split('\n')[0]
    chave_publica_github_bytes = linha_chave.encode()

    ecdsa_chave_publica_sv = serialization.load_ssh_public_key(chave_publica_github_bytes)

    chave_privada_dh_cl = parametro_dh_sv.generate_private_key()
    chave_publica_dh_cl = chave_privada_dh_cl.public_key()
    chave_publica_dh_cl_bytes = chave_publica_dh_cl.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    assinatura_cl = b"..."

    send_with_length(s, chave_publica_dh_cl_bytes)
    send_with_length(s, ecdsa_chave_publica_bytes)
    send_with_length(s, assinatura_cl)
    send_with_length(s, username_bytes)

    mensagem_assinada = dh_chave_publica_sv_bytes + username_sv_bytes
    try:
        ecdsa_chave_publica_sv.verify(
            assinatura_sv,
            mensagem_assinada,
            ec.ECDSA(hashes.SHA256())
        )
        print("Assinatura válida! Servidor autêntico:", username_sv_bytes.decode())

        chave_compartilhada_cl = chave_privada_dh_cl.exchange(dh_chave_publica_sv)
        digest = hashlib.sha256(chave_compartilhada_cl).hexdigest()
        send_with_length(s, digest.encode())

        resposta = recv_with_length(s).decode()
        if resposta != "OK":
            raise ValueError("Falha na validação da chave compartilhada")
        print("Chave compartilhada validada com sucesso!")

        salt = recv_with_length(s)
        print("Derivando chaves...")
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=64,
            salt=salt,
            iterations=100_000,
        )
        chaves_derivadas = kdf.derive(chave_compartilhada_cl)
        chave_aes_cl = chaves_derivadas[:32]
        chave_hmac_cl = chaves_derivadas[32:]
        print("Chaves derivadas com sucesso!")

        mensagem = "Opa michel dá um 10 pra nois foi dificil fazer isso funcionar."
        mensagem_bytes = mensagem.encode("utf-8")

        iv = os.urandom(16)
        padder = padding.PKCS7(128).padder()
        mensagem_com_padding = padder.update(mensagem_bytes) + padder.finalize()

        cipher = Cipher(algorithms.AES(chave_aes_cl), modes.CBC(iv))
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(mensagem_com_padding) + encryptor.finalize()

        hmac_tag = hmac.new(
            chave_hmac_cl,
            iv + ciphertext,
            hashlib.sha256
        ).digest()

        pacote = hmac_tag + iv + ciphertext
        send_with_length(s, pacote)
        print("Mensagem criptografada enviada!")

    except Exception as e:
        print(f"[ERRO] {e}")
        traceback.print_exc()