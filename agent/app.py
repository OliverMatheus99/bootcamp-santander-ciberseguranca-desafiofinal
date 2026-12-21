import base64
import hashlib
import hmac
import secrets
import sqlite3


BANCO_DE_DADOS = "banco_de_dados.db"
_ITERACOES_PBKDF2 = 600_000
_SALT_BYTES = 16
_HASH_BYTES = 32
_VERSAO_MIGRACAO_SENHAS = 1
_PREFIXO_HASH = "pbkdf2_sha256$"


def _gerar_hash_senha(senha: str) -> str:
    salt = secrets.token_bytes(_SALT_BYTES)
    derivado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2, dklen=_HASH_BYTES
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    derivado_b64 = base64.b64encode(derivado).decode("ascii")
    return f"{_PREFIXO_HASH}{_ITERACOES_PBKDF2}${salt_b64}${derivado_b64}"


def _verificar_hash_senha(senha: str, senha_armazenada: str) -> bool:
    try:
        algoritmo, iteracoes_texto, salt_b64, derivado_b64 = senha_armazenada.split("$", 3)
        iteracoes = int(iteracoes_texto)
        if algoritmo != "pbkdf2_sha256" or not 600_000 <= iteracoes <= 2_000_000:
            return False

        salt = base64.b64decode(salt_b64, validate=True)
        derivado_esperado = base64.b64decode(derivado_b64, validate=True)
        if len(salt) != _SALT_BYTES or len(derivado_esperado) != _HASH_BYTES:
            return False

        derivado_calculado = hashlib.pbkdf2_hmac(
            "sha256", senha.encode("utf-8"), salt, iteracoes, dklen=_HASH_BYTES
        )
        return hmac.compare_digest(derivado_calculado, derivado_esperado)
    except (AttributeError, ValueError, TypeError):
        return False


def _preparar_banco(conexao: sqlite3.Connection) -> None:
    cursor = conexao.cursor()
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS usuarios "
        "(username TEXT PRIMARY KEY, password TEXT NOT NULL)"
    )
    cursor.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations "
        "(version INTEGER PRIMARY KEY)"
    )

    migracao = cursor.execute(
        "SELECT 1 FROM schema_migrations WHERE version = ?",
        (_VERSAO_MIGRACAO_SENHAS,),
    ).fetchone()
    if migracao:
        return

    try:
        cursor.execute("BEGIN IMMEDIATE")
        migracao = cursor.execute(
            "SELECT 1 FROM schema_migrations WHERE version = ?",
            (_VERSAO_MIGRACAO_SENHAS,),
        ).fetchone()
        if not migracao:
            usuarios_legados = cursor.execute(
                "SELECT username, password FROM usuarios"
            ).fetchall()
            for usuario, senha_legada in usuarios_legados:
                if senha_legada is None:
                    continue
                if not isinstance(senha_legada, str):
                    raise ValueError("Formato de senha legado inválido.")
                cursor.execute(
                    "UPDATE usuarios SET password = ? "
                    "WHERE username = ? AND password = ?",
                    (_gerar_hash_senha(senha_legada), usuario, senha_legada),
                )
            cursor.execute(
                "INSERT INTO schema_migrations (version) VALUES (?)",
                (_VERSAO_MIGRACAO_SENHAS,),
            )
        conexao.commit()
    except Exception:
        conexao.rollback()
        raise


def _abrir_conexao() -> sqlite3.Connection:
    conexao = sqlite3.connect(BANCO_DE_DADOS)
    try:
        _preparar_banco(conexao)
    except Exception:
        conexao.close()
        raise
    return conexao


def criar_usuario(usuario: str, senha: str) -> None:
    if not isinstance(usuario, str) or not usuario.strip() or len(usuario) > 255:
        raise ValueError("Usuário inválido.")
    if not isinstance(senha, str) or not senha or len(senha.encode("utf-8")) > 1024:
        raise ValueError("Senha inválida.")

    senha_hash = _gerar_hash_senha(senha)
    conexao = _abrir_conexao()
    try:
        conexao.execute(
            "INSERT INTO usuarios (username, password) VALUES (?, ?)",
            (usuario, senha_hash),
        )
        conexao.commit()
    finally:
        conexao.close()


def fazer_login(usuario: str, senha: str) -> str:
    if (
        not isinstance(usuario, str)
        or not usuario.strip()
        or not isinstance(senha, str)
        or not senha
        or len(senha.encode("utf-8")) > 1024
    ):
        return "Acesso Negado."

    conexao = _abrir_conexao()
    try:
        resultado = conexao.execute(
            "SELECT password FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        ).fetchone()
    finally:
        conexao.close()

    if resultado and _verificar_hash_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."
