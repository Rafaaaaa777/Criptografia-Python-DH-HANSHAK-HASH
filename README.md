Projeto de Criptografia e Autenticação de Mensagens


Este projeto demonstra um sistema de comunicação seguro entre um cliente e um servidor, utilizando múltiplas técnicas de criptografia e autenticação. O principal objetivo foi implementar um protocolo que garanta a confidencialidade, integridade e autenticidade das mensagens trocadas.

Tecnologias e Criptografias Utilizadas
O projeto utiliza a biblioteca de criptografia cryptography de Python, que é reconhecida por sua segurança e robustez. As principais tecnologias de criptografia e autenticação empregadas são:

Diffie-Hellman (DH): Protocolo usado para estabelecer um segredo compartilhado (uma chave secreta) entre o cliente e o servidor, mesmo que a comunicação inicial não seja segura. Isso permite que ambos derivem uma mesma chave simétrica sem nunca a trocarem diretamente.

ECDSA (Elliptic Curve Digital Signature Algorithm): Usado para autenticação. Tanto o cliente quanto o servidor assinam suas chaves públicas DH com suas chaves privadas ECDSA. A verificação dessas assinaturas, feita com as chaves públicas ECDSA obtidas do GitHub, garante que eles estão se comunicando com a entidade correta (por exemplo, "MarlonDeam" ou "clklucas").

AES (Advanced Encryption Standard): Um algoritmo de criptografia simétrica. A chave compartilhada gerada pelo DH é usada para derivar uma chave AES, que então criptografa a mensagem real, garantindo a confidencialidade dos dados.

HMAC (Keyed-Hash Message Authentication Code): Utilizado para garantir a integridade da mensagem. Uma outra chave é derivada do segredo compartilhado para criar um código de autenticação. Isso permite ao receptor verificar se a mensagem não foi alterada durante o transporte.

PBKDF2 (Password-Based Key Derivation Function 2): Uma função de derivação de chave que utiliza o segredo compartilhado e um "salt" aleatório para gerar chaves mais seguras e resistentes a ataques de força bruta, como as chaves para AES e HMAC.
