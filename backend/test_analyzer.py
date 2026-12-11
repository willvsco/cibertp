"""Testes do CodeGuard. Executar com:  python -m unittest test_analyzer.py"""
import io
import unittest

from analyzer import analyze_code
from app import app


def ids(code):
    return [f["rule_id"] for f in analyze_code(code)]


class TestRegras(unittest.TestCase):
    # Casos do Documento de Planejamento
    def test_r1_segredo(self):
        self.assertEqual(ids('const API_KEY = "123456";'), ["R1"])

    def test_r2_senha(self):
        self.assertEqual(ids('password = "admin123"'), ["R2"])

    def test_r3_sql(self):
        code = 'db.query(\n "SELECT * FROM users WHERE id=" + userInput\n);'
        self.assertEqual(ids(code), ["R3"])

    def test_r3_variacoes(self):
        self.assertIn("R3", ids('cur.execute(f"SELECT * FROM u WHERE id={uid}")'))
        self.assertIn("R3", ids('db.query(`SELECT * FROM u WHERE id=${id}`)'))
        self.assertIn("R3", ids('cur.execute("SELECT * FROM u WHERE id=%s" % uid)'))

    def test_r4_xss(self):
        self.assertEqual(ids("element.innerHTML = userInput;"), ["R4"])
        self.assertEqual(ids("innerHTML = userInput;"), ["R4"])

    def test_r5_endpoint(self):
        self.assertEqual(ids("app.get('/admin', (req,res)=>{\n});"), ["R5"])
        flask_code = "@app.route('/admin')\ndef admin():\n    pass"
        self.assertEqual(ids(flask_code), ["R5"])

    # Código seguro não deve gerar achados
    def test_codigo_seguro(self):
        seguro = "\n".join([
            "const API_KEY = process.env.API_KEY;",
            "password = os.environ['DB_PASSWORD']",
            "cur.execute('SELECT * FROM users WHERE id = %s', (uid,))",
            "element.textContent = userInput;",
            "element.innerHTML = '';",
            "app.get('/admin', authMiddleware, (req, res) => {});",
            "@app.route('/admin')\n@login_required\ndef admin(): pass",
            "app.get('/sobre', (req, res) => {});",
        ])
        self.assertEqual(ids(seguro), [])

    def test_segredo_mascarado(self):
        f = analyze_code('const API_KEY = "abcdef123456";')[0]
        self.assertNotIn("abcdef123456", f["snippet"])


class TestAPI(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_codigo_colado(self):
        r = self.client.post("/analyze", data={"code": 'password = "x1"'})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["summary"]["alto"], 1)

    def test_upload(self):
        data = {"file": (io.BytesIO(b"el.innerHTML = q;"), "teste.js"), "code": ""}
        r = self.client.post("/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(r.get_json()["findings"][0]["source"], "teste.js")

    def test_vazio(self):
        r = self.client.post("/analyze", data={"code": "  "})
        self.assertEqual(r.status_code, 400)

    def test_extensao_invalida(self):
        data = {"file": (io.BytesIO(b"x"), "malware.exe")}
        r = self.client.post("/analyze", data=data, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)


if __name__ == "__main__":
    unittest.main()
