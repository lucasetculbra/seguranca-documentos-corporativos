# =============================================================================
# main.py
# Demonstração completa do fluxo de segurança entre Alice (remetente)
# e Bob (destinatário), cobrindo os 4 cenários da prova.
#
# Execute:  python main.py
# =============================================================================

import os
from crypto_utils import (
    # Chaves RSA
    gerar_par_chaves_rsa, salvar_chave_privada, salvar_chave_publica,
    carregar_chave_publica,
    # Criptografia simétrica
    gerar_chave_simetrica, cifrar_documento, decifrar_documento,
    # Criptografia assimétrica
    cifrar_chave_simetrica, decifrar_chave_simetrica,
    # Assinatura digital
    assinar_documento, verificar_assinatura,
)


def banner(titulo: str) -> None:
    """Imprime um separador visual para facilitar a leitura do fluxo."""
    print(f"\n{'=' * 60}")
    print(f"  {titulo}")
    print('=' * 60)


# =============================================================================
# ETAPA 1 – SETUP: Geração de chaves RSA para Alice e Bob
# =============================================================================
banner("ETAPA 1 – Gerando chaves RSA para Alice e Bob")

# Cada participante gera seu par de chaves.
# A chave PÚBLICA pode ser compartilhada livremente.
# A chave PRIVADA nunca sai do dispositivo do dono.

chave_privada_alice, chave_publica_alice = gerar_par_chaves_rsa()
chave_privada_bob,   chave_publica_bob   = gerar_par_chaves_rsa()

# Salvamos em disco para simular o cenário real de troca de chaves públicas.
salvar_chave_privada(chave_privada_alice, "alice_privada.pem")
salvar_chave_publica(chave_publica_alice,  "alice_publica.pem")
salvar_chave_privada(chave_privada_bob,   "bob_privada.pem")
salvar_chave_publica(chave_publica_bob,    "bob_publica.pem")

print("[OK]  Chaves RSA geradas e salvas em disco (.pem).")


# =============================================================================
# ETAPA 2 – Documento original que será protegido
# =============================================================================
banner("ETAPA 2 – Criando documento original")

CONTEUDO_DOCUMENTO = (
    "MEMORANDO CONFIDENCIAL\n"
    "De:      Setor Financeiro (Alice)\n"
    "Para:    Diretoria (Bob)\n"
    "Assunto: Aprovação de orçamento Q2\n\n"
    "Solicitamos aprovação de R$ 500.000,00 para o projeto X.\n"
    "Prazo: 30/04/2026.\n"
)

# Salvamos o documento original em disco para referência.
with open("documento_secreto.txt", "w", encoding="utf-8") as f:
    f.write(CONTEUDO_DOCUMENTO)

documento_bytes = CONTEUDO_DOCUMENTO.encode("utf-8")
print("[OK]  Documento criado:")
print(CONTEUDO_DOCUMENTO)


# =============================================================================
# ETAPA 3 – ALICE ENVIA: Criptografia simétrica do documento
#           -> Resolve CENÁRIO 1 (proteger conteúdo durante envio)
#           -> Resolve CENÁRIO 3 (proteger arquivo armazenado no servidor)
# =============================================================================
banner("ETAPA 3 – Alice cifra o documento com chave simétrica (Fernet/AES)")

# Uma chave simétrica nova é gerada para cada documento (chave de sessão).
# Isso garante que mesmo que uma chave seja comprometida, outros documentos
# permanecem seguros (forward secrecy manual).
chave_simetrica = gerar_chave_simetrica()

documento_cifrado = cifrar_documento(documento_bytes, chave_simetrica)

print(f"[OK]  Documento cifrado ({len(documento_cifrado)} bytes).")
print(f"   Primeiros 60 bytes do token cifrado: {documento_cifrado[:60]} ...")
print("\n   TÉCNICA: AES-128-CBC com autenticação HMAC-SHA256 (via Fernet).")
print("   O arquivo armazenado no servidor também ficará neste formato cifrado.")


# =============================================================================
# ETAPA 4 – ALICE ENVIA: Cifra a chave simétrica com a chave pública de Bob
#           -> Resolve CENÁRIO 4 (troca segura de chaves sem enviar segredos)
# =============================================================================
banner("ETAPA 4 – Alice cifra a chave simétrica com a chave pública de Bob (RSA-OAEP)")

# Alice usa a chave PÚBLICA de Bob (que Bob compartilhou abertamente).
# Somente Bob, com sua chave PRIVADA, poderá recuperar a chave simétrica.
# Nenhum segredo precisa ser enviado pelo canal inseguro!
chave_simetrica_cifrada = cifrar_chave_simetrica(chave_simetrica, chave_publica_bob)

print(f"[OK]  Chave simétrica cifrada com RSA-OAEP ({len(chave_simetrica_cifrada)} bytes).")
print("\n   TÉCNICA: RSA-OAEP com SHA-256.")
print("   Somente Bob (chave privada) consegue recuperar a chave simétrica.")


# =============================================================================
# ETAPA 5 – ALICE ENVIA: Assina o documento com sua chave privada
#           -> Resolve CENÁRIO 2 (garantir autoria e integridade)
# =============================================================================
banner("ETAPA 5 – Alice assina o documento com sua chave privada (RSA-PSS)")

# Alice assina o documento ORIGINAL (não o cifrado).
# Isso garante que Bob possa verificar autoria E integridade após decifrar.
assinatura = assinar_documento(documento_bytes, chave_privada_alice)

print(f"[OK]  Documento assinado ({len(assinatura)} bytes).")
print(f"   Primeiros 32 bytes da assinatura: {assinatura[:32].hex()} ...")
print("\n   TÉCNICA: RSA-PSS com SHA-256.")
print("   Somente a chave pública de Alice pode verificar esta assinatura.")


# =============================================================================
# SIMULAÇÃO DE ENVIO
# Neste ponto, Alice envia para Bob pelo canal de comunicação (e-mail, rede, etc.):
#   1. documento_cifrado       (ninguém além de Bob consegue ler)
#   2. chave_simetrica_cifrada (ninguém além de Bob consegue abrir)
#   3. assinatura              (qualquer um pode verificar, mas só Alice pôde criar)
#   4. alice_publica.pem       (chave pública de Alice, enviada previamente)
# =============================================================================

print("\n   >> Alice envia para Bob: documento cifrado + chave cifrada + assinatura")


# =============================================================================
# ETAPA 6 – BOB RECEBE: Decifra a chave simétrica com sua chave privada
# =============================================================================
banner("ETAPA 6 – Bob decifra a chave simétrica com sua chave privada")

# Bob usa SUA chave privada para recuperar a chave simétrica que Alice gerou.
chave_simetrica_recuperada = decifrar_chave_simetrica(chave_simetrica_cifrada, chave_privada_bob)

chaves_iguais = chave_simetrica_recuperada == chave_simetrica
print(f"[OK]  Chave simétrica recuperada com sucesso: {chaves_iguais}")


# =============================================================================
# ETAPA 7 – BOB RECEBE: Decifra o documento com a chave simétrica recuperada
# =============================================================================
banner("ETAPA 7 – Bob decifra o documento com a chave simétrica")

documento_decifrado_bytes = decifrar_documento(documento_cifrado, chave_simetrica_recuperada)
documento_decifrado = documento_decifrado_bytes.decode("utf-8")

print("[OK]  Documento decifrado com sucesso:")
print(documento_decifrado)


# =============================================================================
# ETAPA 8 – BOB VERIFICA: Valida a assinatura de Alice
# =============================================================================
banner("ETAPA 8 – Bob verifica a assinatura de Alice (RSA-PSS)")

# Bob carrega a chave pública de Alice (compartilhada publicamente).
chave_publica_alice_carregada = carregar_chave_publica("alice_publica.pem")

assinatura_valida = verificar_assinatura(
    documento_decifrado_bytes,
    assinatura,
    chave_publica_alice_carregada,
)

if assinatura_valida:
    print("[OK]  Assinatura VÁLIDA – documento é autêntico e não foi adulterado.")
else:
    print("[ERRO]  Assinatura INVÁLIDA – documento pode ter sido alterado!")


# =============================================================================
# ETAPA 9 – DEMONSTRAÇÃO DE FALHA: Adulteração detectada
# =============================================================================
banner("ETAPA 9 – Demonstração: adulteração do documento é detectada")

# Simulamos um atacante que altera o conteúdo do documento após a assinatura.
documento_adulterado = (CONTEUDO_DOCUMENTO + "\nP.S.: Valor alterado para R$ 5.000.000,00\n")
documento_adulterado_bytes = documento_adulterado.encode("utf-8")

assinatura_valida_adulterado = verificar_assinatura(
    documento_adulterado_bytes,
    assinatura,
    chave_publica_alice_carregada,
)

if not assinatura_valida_adulterado:
    print("[OK]  Adulteração DETECTADA – a assinatura não corresponde ao documento modificado.")
    print("   Isso prova que qualquer alteração no conteúdo invalida a assinatura.")
else:
    print("[ERRO]  ERRO: adulteração não foi detectada (isso não deveria acontecer).")


# =============================================================================
# RESUMO FINAL
# =============================================================================
banner("RESUMO – Cenários cobertos")

print("""
  Cenário 1 – Proteger conteúdo durante envio:
    -> Documento cifrado com AES (Fernet). Interceptadores veem apenas bytes aleatórios.

  Cenário 2 – Garantir autoria e integridade:
    -> Assinatura RSA-PSS. Qualquer alteração invalida a assinatura.

  Cenário 3 – Proteger arquivos armazenados no servidor:
    -> O mesmo arquivo cifrado (Fernet) é armazenado. Sem a chave simétrica, é ilegível.

  Cenário 4 – Troca segura de chaves sem enviar segredos manualmente:
    -> Chave simétrica cifrada com RSA-OAEP (chave pública do destinatário).
      Nenhum segredo trafega em claro pelo canal de comunicação.
""")


# =============================================================================
# LIMPEZA: remove os arquivos .pem gerados (opcional)
# =============================================================================
for arq in ["alice_privada.pem", "alice_publica.pem", "bob_privada.pem", "bob_publica.pem"]:
    if os.path.exists(arq):
        os.remove(arq)
