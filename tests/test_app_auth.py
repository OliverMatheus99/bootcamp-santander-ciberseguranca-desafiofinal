import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from agent import app


class AutenticacaoTestes(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.temp_dir.name) / "usuarios.db")
        self.db_path_patch = patch.object(
            app, "BANCO_DE_DADOS", self.db_path, create=True
        )
        self.db_path_patch.start()

    def tearDown(self):
        self.db_path_patch.stop()
        self.temp_dir.cleanup()

    def test_novo_usuario_armazena_hash_e_login_verifica_senha(self):
        app.criar_usuario("ana", "senha-segura")

        with closing(sqlite3.connect(self.db_path)) as conexao:
            senha_armazenada = conexao.execute(
                "SELECT password FROM usuarios WHERE username = ?", ("ana",)
            ).fetchone()[0]

        self.assertNotEqual(senha_armazenada, "senha-segura")
        self.assertTrue(senha_armazenada.startswith("pbkdf2_sha256$"))
        self.assertEqual(app.fazer_login("ana", "senha-segura"), "Acesso Permitido!")
        self.assertEqual(app.fazer_login("ana", "senha-errada"), "Acesso Negado.")

    def test_migra_senhas_legadas_em_texto_plano(self):
        with closing(sqlite3.connect(self.db_path)) as conexao:
            conexao.execute(
                "CREATE TABLE usuarios (username TEXT PRIMARY KEY, password TEXT NOT NULL)"
            )
            conexao.execute(
                "INSERT INTO usuarios VALUES (?, ?)", ("bia", "senha-legada")
            )
            conexao.commit()

        self.assertEqual(app.fazer_login("bia", "senha-legada"), "Acesso Permitido!")

        with closing(sqlite3.connect(self.db_path)) as conexao:
            senha_armazenada = conexao.execute(
                "SELECT password FROM usuarios WHERE username = ?", ("bia",)
            ).fetchone()[0]

        self.assertNotEqual(senha_armazenada, "senha-legada")
        self.assertTrue(senha_armazenada.startswith("pbkdf2_sha256$"))

    def test_entrada_sql_like_nao_contorna_login(self):
        app.criar_usuario("caio", "senha-correta")

        self.assertEqual(
            app.fazer_login("caio' OR '1'='1", "senha-errada"), "Acesso Negado."
        )
        self.assertEqual(
            app.fazer_login("caio", "senha-errada' OR '1'='1"), "Acesso Negado."
        )

    def test_rejeita_senha_vazia_no_cadastro(self):
        with self.assertRaises(ValueError):
            app.criar_usuario("dani", "")


if __name__ == "__main__":
    unittest.main()
