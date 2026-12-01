# Comunicação Segura entre Cliente e Servidor — Python

Projeto acadêmico que demonstra uma troca de mensagens entre cliente e servidor utilizando mecanismos de estabelecimento de chave, autenticação, criptografia simétrica e verificação de integridade.

## Objetivos

Explorar, em um exemplo prático, como diferentes primitivas criptográficas podem trabalhar em conjunto para oferecer:

- **Confidencialidade:** proteger o conteúdo das mensagens.
- **Integridade:** permitir a identificação de alterações nos dados transmitidos.
- **Autenticidade:** verificar a identidade associada às chaves públicas utilizadas na comunicação.

## Tecnologias e conceitos

| Tecnologia | Papel no projeto |
| --- | --- |
| Diffie–Hellman (DH) | Estabelecimento de um segredo compartilhado entre cliente e servidor |
| ECDSA | Assinatura e verificação das chaves públicas DH |
| AES | Criptografia simétrica das mensagens |
| HMAC | Verificação de integridade e autenticidade dos dados |
| PBKDF2 | Derivação de material criptográfico a partir do segredo compartilhado |
| Python `cryptography` | Biblioteca utilizada nas operações criptográficas |

## Estrutura

```text
.
├── cliente.py
├── servidor.py
└── README.md
```

- `cliente.py`: implementação do lado cliente.
- `servidor.py`: implementação do lado servidor.

## Como executar

O projeto utiliza a biblioteca `cryptography`. Em um ambiente virtual Python, instale a dependência:

```bash
python -m pip install cryptography
```

Inicie o servidor em um terminal e execute o cliente em outro:

```bash
python servidor.py
python cliente.py
```

A execução pode depender da configuração de endereços, chaves e conectividade definida nos arquivos do projeto.

## Observações de segurança

Este repositório tem finalidade educacional e não representa uma implementação criptográfica auditada ou pronta para proteger informações de produção. Em aplicações reais, utilize protocolos estabelecidos e bibliotecas mantidas, valide cuidadosamente a origem das chaves públicas e evite criar protocolos criptográficos próprios.

## Aprendizados

- Comunicação cliente-servidor em Python
- Troca de chaves e criptografia híbrida
- Assinaturas digitais
- Derivação de chaves
- Integridade de mensagens
- Organização de aplicações em módulos

## Autor

Rafael Benjamin Aquino Silva
