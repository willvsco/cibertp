"""
CodeGuard - API Flask

Endpoint principal:
    POST /analyze   (multipart/form-data)
        file -> arquivo de código (opcional)
        code -> código colado no textarea (opcional)

Resposta:
    {
      "findings": [ {title, risk, problem, fix, line, snippet, owasp, cwe, rule_id, source}, ... ],
      "summary":  {total, alto, medio, baixo}
    }
"""

import os

from flask import Flask, jsonify, request, send_from_directory

from analyzer import analyze_code, summarize

FRONTEND_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "frontend")

ALLOWED_EXTENSIONS = {
    "js", "jsx", "ts", "tsx", "py", "php", "java", "cs", "rb", "go",
    "html", "htm", "sql", "txt", "env", "json", "yml", "yaml",
}
MAX_CODE_CHARS = 200_000

app = Flask(__name__, static_folder=None)
# Limite de upload (1 MB): evita abuso com arquivos enormes
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024

# Origens permitidas para o frontend (CORS). Ajuste se servir em outra porta.
ALLOWED_ORIGINS = {
    "http://127.0.0.1:5000", "http://localhost:5000",
    "http://127.0.0.1:5500", "http://localhost:5500",  # Live Server (VS Code)
    "null",  # index.html aberto direto do disco (file://)
}


@app.after_request
def add_headers(response):
    origin = request.headers.get("Origin")
    if origin in ALLOWED_ORIGINS:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


def _allowed_file(filename):
    if "." not in filename:
        return False
    return filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def _error(message, status=400):
    # "findings": [] mantém o formato esperado pelo frontend
    return jsonify({"error": message, "findings": []}), status


@app.route("/analyze", methods=["POST"])
def analyze():
    sources = []

    # 1) Arquivo enviado
    uploaded = request.files.get("file")
    if uploaded and uploaded.filename:
        if not _allowed_file(uploaded.filename):
            return _error("Tipo de arquivo não suportado.")
        content = uploaded.read().decode("utf-8", errors="replace")
        sources.append((os.path.basename(uploaded.filename), content))

    # 2) Código colado no textarea
    code = request.form.get("code", "")
    if code.strip():
        sources.append(("código colado", code))

    if not sources:
        return _error("Envie um arquivo ou cole um código para análise.")

    findings = []
    for name, content in sources:
        if len(content) > MAX_CODE_CHARS:
            return _error(f"Código muito grande (limite de {MAX_CODE_CHARS} caracteres).", 413)
        for f in analyze_code(content):
            f["source"] = name
            findings.append(f)

    return jsonify({"findings": findings, "summary": summarize(findings)})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


# Serve o frontend em http://127.0.0.1:5000/ (opcional, facilita a demo)
@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/<path:filename>")
def frontend_files(filename):
    return send_from_directory(FRONTEND_DIR, filename)


@app.errorhandler(413)
def too_large(_):
    return _error("Arquivo muito grande (limite de 1 MB).", 413)


if __name__ == "__main__":
    # debug desligado por padrão: o debugger do Flask permite execução de código
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="127.0.0.1", port=5000, debug=debug)
