# Segurança de Sistemas – Projeto Demonstrativo

Projeto em Python que combina criptografia simétrica, assimétrica e assinatura digital.

## Como executar

```bash
pip install cryptography
python main.py
```

## Estrutura

| Arquivo | Responsabilidade |
|---|---|
| `crypto_utils.py` | Todas as funções criptográficas (geração de chaves, cifração, assinatura) |
| `main.py` | Fluxo completo de demonstração (Alice → Bob) |

---

## Cenários e técnicas utilizadas

### Cenário 1 – Proteger o conteúdo de documentos durante o envio entre setores
**Técnica:** Criptografia simétrica com **Fernet (AES-128-CBC + HMAC-SHA256)**

O documento é cifrado antes do envio. Quem interceptar o tráfego vê apenas bytes aleatórios, sem qualquer possibilidade de leitura.

Funções: `gerar_chave_simetrica()`, `cifrar_documento()`, `decifrar_documento()`

---

### Cenário 2 – Garantir autoria e integridade do documento
**Técnica:** Assinatura digital com **RSA-PSS + SHA-256**

O remetente (Alice) assina o documento com sua chave privada. O destinatário (Bob) verifica a assinatura com a chave pública de Alice. Se o documento for alterado em qualquer caractere, a verificação falha — provando tanto a autoria quanto a integridade.

Funções: `assinar_documento()`, `verificar_assinatura()`

---

### Cenário 3 – Proteger arquivos armazenados no servidor
**Técnica:** Criptografia simétrica com **Fernet** (mesmo mecanismo do Cenário 1)

O arquivo armazenado em disco permanece no formato cifrado. Sem a chave simétrica, o arquivo é ilegível mesmo que o servidor seja comprometido.

Funções: `cifrar_documento()`, `decifrar_documento()`

---

### Cenário 4 – Resolver a troca segura de chaves sem enviar segredos manualmente
**Técnica:** Criptografia assimétrica com **RSA-OAEP + SHA-256**

Alice cifra a chave simétrica usando a chave *pública* de Bob (que pode ser distribuída livremente). Apenas Bob, de posse de sua chave *privada*, consegue recuperar a chave simétrica. Nenhum segredo precisa ser enviado pelo canal inseguro.

Funções: `cifrar_chave_simetrica()`, `decifrar_chave_simetrica()`

---

## Fluxo resumido

```
Alice                                       Bob
  |                                          |
  |-- gera chave simétrica                   |
  |-- cifra documento (AES)  ─────────────►  |
  |-- cifra chave c/ pub_Bob (RSA-OAEP) ──►  |-- decifra chave (priv_Bob)
  |-- assina documento (RSA-PSS) ──────────►  |-- decifra documento (AES)
  |                                          |-- verifica assinatura (pub_Alice)
```
