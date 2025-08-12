import socket
import hashlib
import os
import requests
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

# ------Configurações iniciais------
parametro = dh.generate_parameters(generator=2, key_size=2048)
dh_chave_privada = parametro.generate_private_key()
dh_chave_publica = dh_chave_privada.public_key()

# ------Configuração ECDSA para assinatura (REMOVIDO: CHAVE PRIVADA E SENHA)------
# A chave privada deve ser carregada de forma segura em um ambiente de produção.
ecdsa_chave_privada = None
ecdsa_chave_publica = None

#------CRIAÇÃO DO USERNAME------
username_sv = "seu_username_github" # Substitua por um placeholder
username_bytes = username_sv.encode("utf-8")

# ------Serialização das chaves------
parametro_dh_bytes = parametro.parameter_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.ParameterFormat.PKCS3
)
dh_chave_publica_bytes = dh_chave_publica.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)
ecdsa_chave_publica_bytes = b"..." # Placeholder para a chave pública

# ------Assinatura (REMOVIDO: Assinatura depende da chave privada)------
# Esta linha é crucial para a autenticação e deve ser feita com a chave privada
# em um ambiente seguro.
assinatura_sv = b"..."

# ------Servidor------
HOST = '127.0.0.1'
PORT = 50000

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORT))
    s.listen()
    print("Servidor (Alice) pronto. Aguardando conexão...")

    conn, addr = s.accept()
    with conn:
        print(f"Conectado a {addr}")

        # ------Envio de dados para o cliente------
        send_with_length(conn, parametro_dh_bytes)
        send_with_length(conn, dh_chave_publica_bytes)
        send_with_length(conn, ecdsa_chave_publica_bytes)
        send_with_length(conn, assinatura_sv)
        send_with_length(conn, username_bytes)
        print("Dados iniciais enviados")

        #------Recebimento de dados do cliente------
        dh_chave_publica_cl_bytes = recv_with_length(conn)
        ecdsa_chave_publica_cl_bytes = recv_with_length(conn)
        assinatura_cl = recv_with_length(conn)
        username_cl_bytes = recv_with_length(conn)
        print("Dados do cliente recebidos")

        # ------VALIDAÇÃO------
        dh_chave_publica_cl = serialization.load_pem_public_key(dh_chave_publica_cl_bytes)
        mensagem_assinada = dh_chave_publica_cl_bytes + username_cl_bytes
        
        # ------CHAVE PUBLICA ECDSA GITHUB DO CLIENTE------
        username_cl = username_cl_bytes.decode()
        print("Buscando chave pública ECDSA de", username_cl)

        url_chave_publico_github = f"https://github.com/{username_cl}.keys"
        resp = requests.get(url_chave_publico_github)

        if resp.status_code != 200:
            raise ValueError(f"Erro ao obter chave pública de {username_cl_bytes} no GitHub")

        linha_chave = resp.text.strip().split('\n')[0]
        chave_publica_github_bytes = linha_chave.encode()

        ecdsa_chave_publica_cl = serialization.load_ssh_public_key(chave_publica_github_bytes)
        
        try:
            # ------VERIFICAÇÃO DA ASSINATURA------
            ecdsa_chave_publica_cl.verify(
                assinatura_cl,
                mensagem_assinada,
                ec.ECDSA(hashes.SHA256())
            )
            print("Assinatura válida! Mensagem autêntica:", username_cl_bytes.decode())

            # ------TROCA DE CHAVES DH------
            chave_compartilhada_sv = dh_chave_privada.exchange(dh_chave_publica_cl)
            digest = hashlib.sha256(chave_compartilhada_sv).hexdigest()

            hash_cliente = recv_with_length(conn).decode()
            if hash_cliente == digest:
                print("Chave validada com sucesso!")
                send_with_length(conn, b"OK")
            else:
                print("Falha na validação do segredo compartilhado!")
                send_with_length(conn, b"FALHA")
                raise ValueError("Validação de chave falhou")

            # ------DERIVAÇÃO------ 
            salt = os.urandom(16)
            send_with_length(conn, salt)
            print("Derivando chaves...")

            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=64,
                salt=salt,
                iterations=100_000,
            )
            chaves_derivadas = kdf.derive(chave_compartilhada_sv)
            chave_aes_sv = chaves_derivadas[:32]
            chave_hmac_sv = chaves_derivadas[32:]
            print("Chaves derivadas com sucesso!")

            # ------Recebimento da mensagem criptografada------
            print("Aguardando mensagem criptografada...")
            pacote = recv_with_length(conn)
            hmac_tag_recebido = pacote[:32]
            iv_recebido = pacote[32:48]
            ciphertext = pacote[48:]

            # ------Verificação HMAC------
            hmac_calculado = hmac.new(
                chave_hmac_sv,
                iv_recebido + ciphertext,
                hashlib.sha256
            ).digest()

            if not hmac.compare_digest(hmac_tag_recebido, hmac_calculado):
                print("[ERRO] HMAC inválido! Mensagem corrompida.")
            else:
                # ------Descriptografia AES------
                cipher = Cipher(
                    algorithms.AES(chave_aes_sv),
                    modes.CBC(iv_recebido),
                )
                decryptor = cipher.decryptor()
                dados_com_padding = decryptor.update(ciphertext) + decryptor.finalize()

                # ------Remoção do padding------
                unpadder = padding.PKCS7(128).unpadder()
                mensagem = unpadder.update(dados_com_padding) + unpadder.finalize()
                print("Mensagem recebida:", mensagem.decode())

        except Exception as e:
            print(f"[ERRO CRÍTICO] {e}")
            traceback.print_exc()