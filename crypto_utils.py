# =============================================================================
# crypto_utils.py
# Utilitários de criptografia para o projeto de Segurança de Sistemas.
#
# Técnicas utilizadas:
#   - Criptografia SIMÉTRICA:   Fernet (AES-128-CBC + HMAC-SHA256)
#   - Criptografia ASSIMÉTRICA: RSA-OAEP (para proteger a chave simétrica)
#   - Assinatura DIGITAL:       RSA-PSS com SHA-256
# =============================================================================

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.fernet import Fernet


# ---------------------------------------------------------------------------
# BLOCO 1 – Geração e persistência de chaves RSA
# ---------------------------------------------------------------------------

def gerar_par_chaves_rsa(tamanho: int = 2048) -> tuple:
    """
    Gera um par de chaves RSA (privada + pública).

    O parâmetro 'tamanho' define quantos bits a chave terá.
    2048 bits é o mínimo recomendado hoje; 4096 oferece maior segurança
    ao custo de operações mais lentas.
    """
    chave_privada = rsa.generate_private_key(
        public_exponent=65537,  # expoente público padrão e seguro
        key_size=tamanho,
    )
    chave_publica = chave_privada.public_key()
    return chave_privada, chave_publica


def salvar_chave_privada(chave, caminho: str) -> None:
    """
    Salva a chave privada em disco no formato PEM (texto Base64 com cabeçalho).
    ATENÇÃO: sem senha – em produção, use BestAvailableEncryption(senha).
    """
    pem = chave.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(caminho, "wb") as f:
        f.write(pem)


def salvar_chave_publica(chave, caminho: str) -> None:
    """Salva a chave pública em disco no formato PEM (SubjectPublicKeyInfo)."""
    pem = chave.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(caminho, "wb") as f:
        f.write(pem)


def carregar_chave_privada(caminho: str):
    """Carrega uma chave privada RSA de um arquivo PEM."""
    with open(caminho, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def carregar_chave_publica(caminho: str):
    """Carrega uma chave pública RSA de um arquivo PEM."""
    with open(caminho, "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ---------------------------------------------------------------------------
# BLOCO 2 – Criptografia Simétrica (Fernet = AES-128-CBC + HMAC-SHA256)
# ---------------------------------------------------------------------------
# Por que simétrica para o conteúdo?
#   → Muito mais rápida que RSA para grandes volumes de dados.
#   O problema é: como enviar a chave com segurança? → Bloco 3 resolve isso.

def gerar_chave_simetrica() -> bytes:
    """
    Gera uma chave simétrica aleatória de 256 bits para o Fernet.
    Cada sessão/documento deve usar uma chave diferente (chave de sessão).
    """
    return Fernet.generate_key()


def cifrar_documento(dados: bytes, chave_simetrica: bytes) -> bytes:
    """
    Cifra os dados com a chave simétrica usando Fernet.
    O token resultante já inclui IV aleatório + autenticação (HMAC).
    """
    f = Fernet(chave_simetrica)
    return f.encrypt(dados)


def decifrar_documento(token_cifrado: bytes, chave_simetrica: bytes) -> bytes:
    """
    Decifra o token Fernet. Lança exceção se a chave estiver errada
    ou se o conteúdo tiver sido adulterado (HMAC falha automaticamente).
    """
    f = Fernet(chave_simetrica)
    return f.decrypt(token_cifrado)


# ---------------------------------------------------------------------------
# BLOCO 3 – Criptografia Assimétrica (RSA-OAEP)
# ---------------------------------------------------------------------------
# Resolve o "problema de distribuição de chaves":
#   Alice cifra a chave simétrica com a chave PÚBLICA de Bob.
#   Somente Bob (dono da chave PRIVADA) consegue abrir.
#   Nunca há necessidade de compartilhar segredos pelo canal inseguro.

def cifrar_chave_simetrica(chave_simetrica: bytes, chave_publica) -> bytes:
    """
    Cifra a chave simétrica com a chave pública RSA do destinatário.
    Usa OAEP com SHA-256 – padding moderno e seguro contra ataques de oráculo.
    """
    return chave_publica.encrypt(
        chave_simetrica,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def decifrar_chave_simetrica(chave_cifrada: bytes, chave_privada) -> bytes:
    """
    Decifra a chave simétrica com a chave privada RSA do destinatário.
    Apenas quem possui a chave privada consegue recuperar o segredo.
    """
    return chave_privada.decrypt(
        chave_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# ---------------------------------------------------------------------------
# BLOCO 4 – Assinatura Digital (RSA-PSS + SHA-256)
# ---------------------------------------------------------------------------
# Garante AUTORIA  → só quem tem a chave privada consegue assinar.
# Garante INTEGRIDADE → qualquer alteração no documento invalida a assinatura.

def assinar_documento(dados: bytes, chave_privada) -> bytes:
    """
    Assina os dados com a chave privada do remetente.
    PSS (Probabilistic Signature Scheme) é o padding mais seguro para RSA.
    Internamente, calcula SHA-256 dos dados antes de assinar.
    """
    return chave_privada.sign(
        dados,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verificar_assinatura(dados: bytes, assinatura: bytes, chave_publica) -> bool:
    """
    Verifica a assinatura usando a chave pública do remetente.
    Retorna True se válida, False se o documento foi alterado ou a chave é errada.
    """
    try:
        chave_publica.verify(
            assinatura,
            dados,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        # verify() lança exceção em caso de falha – convertemos para bool legível
        return False
