"""
CodeGuard - Motor de Regras (Regex)

Analisa o código linha a linha e aplica as 5 regras definidas no
Documento de Planejamento. Cada achado retorna os campos que o
frontend já consome (title, risk, problem, fix) e alguns campos extras
(line, snippet, rule_id, owasp, cwe) para enriquecer o relatório.
"""

import re

# Limite de tamanho por linha: evita lentidão do regex em linhas gigantes
# (ex.: arquivos minificados).
MAX_LINE_LENGTH = 2000

# ---------------------------------------------------------------------------
# Padrões
# ---------------------------------------------------------------------------

# Regra 1 - Segredos hardcoded: nome de variável sugestivo + string literal
SECRET_ASSIGN = re.compile(
    r"""(?i)\b[\w-]*(api[_-]?key|apikey|secret|token|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?key)[\w-]*["']?\s*[:=]\s*["']([^"']{4,})["']"""
)
# Formatos conhecidos de chaves (AWS, GitHub, Google, Stripe, chave privada PEM)
KNOWN_KEY_FORMATS = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9A-Za-z]{16,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)"
)

# Regra 2 - Senha em texto puro
PASSWORD_ASSIGN = re.compile(
    r"""(?i)\b[\w-]*(password|passwd|pwd|senha)[\w-]*["']?\s*[:=]\s*["']([^"']+)["']"""
)

# Regra 3 - Possível SQL Injection: string com comando SQL + concatenação/interpolação
SQL_KEYWORDS = r"(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|DROP|WHERE)\b"
SQL_INJECTION_PATTERNS = [
    # "SELECT ... " + variavel   |   variavel + " ... WHERE ..."
    re.compile(r"""(?i)["'][^"']*""" + SQL_KEYWORDS + r"""[^"']*["']\s*\+"""),
    re.compile(r"""(?i)\+\s*["'][^"']*""" + SQL_KEYWORDS),
    # Template literal JS: `SELECT ... ${variavel}`
    re.compile(r"(?i)`[^`]*" + SQL_KEYWORDS + r"[^`]*\$\{"),
    # f-string Python: f"SELECT ... {variavel}"
    re.compile(r"""(?i)\bf["'][^"']*""" + SQL_KEYWORDS + r"""[^"']*\{"""),
    # Formatação Python: "SELECT ... %s" % x   |   "SELECT ...".format(x)
    re.compile(r"""(?i)["'][^"']*""" + SQL_KEYWORDS + r"""[^"']*["']\s*(%|\.format\()"""),
]

# Regra 4 - Possível XSS: sinks que interpretam HTML
XSS_PATTERNS = [
    re.compile(r"\b(innerHTML|outerHTML)\s*\+?=(?!=)\s*(.*)"),
    re.compile(r"\bdocument\.write(ln)?\s*\("),
    re.compile(r"\binsertAdjacentHTML\s*\("),
    re.compile(r"\bdangerouslySetInnerHTML\b"),
    re.compile(r"\|\s*safe\b"),  # Jinja2/Django: desativa o escape automático
]
# Atribuição de literal fixo, sem interpolação (ex.: innerHTML = '') não é risco
STATIC_LITERAL = re.compile(r"""^\s*(["'])[^"'`]*\1\s*;?\s*$""")

# Regra 5 - Endpoint sem proteção
# Express: app.get('/rota', (req, res) => ...)  -> handler direto, sem middleware
EXPRESS_ROUTE = re.compile(
    r"""\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*["'`]([^"'`]+)["'`]\s*,\s*(async\s+)?(\(\s*req|req\s*=>|function\s*\()"""
)
# Flask: @app.route('/rota') / @bp.get('/rota')
FLASK_ROUTE = re.compile(
    r"""^\s*@\w+\.(route|get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']"""
)
FLASK_AUTH_DECORATOR = re.compile(r"(?i)^\s*@.*(login_required|auth|jwt_required|permission|roles?_required)")
# Rotas consideradas sensíveis (reduz falsos positivos em rotas públicas)
SENSITIVE_PATH = re.compile(
    r"(?i)(admin|dashboard|config|settings|user|account|conta|usuario|delete|manage|internal|private|painel|api/)"
)

# ---------------------------------------------------------------------------
# Metadados das regras (texto exibido no frontend)
# ---------------------------------------------------------------------------

RULES = {
    "R1": {
        "title": "Segredo Hardcoded",
        "risk": "Alto",
        "problem": "Possível segredo (chave de API, token) exposto no código.",
        "fix": "Utilizar variáveis de ambiente ou um cofre de segredos e revogar a chave exposta.",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "cwe": "CWE-798",
    },
    "R2": {
        "title": "Senha em Texto Puro",
        "risk": "Alto",
        "problem": "Senha armazenada diretamente no código.",
        "fix": "Utilizar armazenamento seguro e variáveis de ambiente; senhas de usuários devem ser guardadas com hash (bcrypt/Argon2).",
        "owasp": "A07:2021 - Identification and Authentication Failures",
        "cwe": "CWE-259",
    },
    "R3": {
        "title": "Possível SQL Injection",
        "risk": "Alto",
        "problem": "Concatenação de entrada do usuário em consultas SQL.",
        "fix": "Utilizar consultas parametrizadas (prepared statements) ou um ORM.",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-89",
    },
    "R4": {
        "title": "Possível XSS",
        "risk": "Médio",
        "problem": "Dados do usuário sendo renderizados como HTML sem sanitização.",
        "fix": "Utilizar textContent ou biblioteca de sanitização (ex.: DOMPurify).",
        "owasp": "A03:2021 - Injection",
        "cwe": "CWE-79",
    },
    "R5": {
        "title": "Endpoint Sem Proteção",
        "risk": "Médio",
        "problem": "Rota sensível sem mecanismo aparente de autenticação.",
        "fix": "Adicionar middleware/decorator de autenticação e verificar autorização.",
        "owasp": "A01:2021 - Broken Access Control",
        "cwe": "CWE-306",
    },
}

RISK_ORDER = {"Alto": 0, "Médio": 1, "Baixo": 2}


# ---------------------------------------------------------------------------
# Funções auxiliares
# ---------------------------------------------------------------------------

def _mask_secret(line, value):
    """Mascara o valor do segredo no trecho retornado, para não reexpô-lo."""
    if len(value) <= 4:
        masked = "*" * len(value)
    else:
        masked = value[:2] + "*" * (len(value) - 4) + value[-2:]
    return line.replace(value, masked)


def _is_placeholder(value):
    """Ignora valores de exemplo óbvios (ex.: 'changeme', '<your-key>', '${VAR}')."""
    v = value.strip().lower()
    return (
        v in {"", "changeme", "your_api_key", "your-api-key", "xxx", "xxxx", "none", "null"}
        or v.startswith("<") or v.startswith("${") or v.startswith("{{")
    )


def _finding(rule_id, line_number, snippet):
    rule = RULES[rule_id]
    return {
        "rule_id": rule_id,
        "title": rule["title"],
        "risk": rule["risk"],
        "problem": rule["problem"],
        "fix": rule["fix"],
        "owasp": rule["owasp"],
        "cwe": rule["cwe"],
        "line": line_number,
        "snippet": snippet.strip()[:200],
    }


# ---------------------------------------------------------------------------
# Verificações por regra
# ---------------------------------------------------------------------------

def _check_secrets(line, n):
    m = SECRET_ASSIGN.search(line)
    if m and not _is_placeholder(m.group(2)):
        return [_finding("R1", n, _mask_secret(line, m.group(2)))]
    m = KNOWN_KEY_FORMATS.search(line)
    if m:
        return [_finding("R1", n, _mask_secret(line, m.group(1)))]
    return []


def _check_password(line, n):
    m = PASSWORD_ASSIGN.search(line)
    if m and not _is_placeholder(m.group(2)):
        return [_finding("R2", n, _mask_secret(line, m.group(2)))]
    return []


def _check_sql(line, n):
    if any(p.search(line) for p in SQL_INJECTION_PATTERNS):
        return [_finding("R3", n, line)]
    return []


def _check_xss(line, n):
    for p in XSS_PATTERNS:
        m = p.search(line)
        if not m:
            continue
        # innerHTML = 'texto fixo' não é vulnerável
        if p is XSS_PATTERNS[0] and STATIC_LITERAL.match(m.group(2)):
            continue
        return [_finding("R4", n, line)]
    return []


def _check_routes(lines, i, line, n):
    # Express: handler direto como 2º argumento = nenhum middleware no meio
    m = EXPRESS_ROUTE.search(line)
    if m and SENSITIVE_PATH.search(m.group(2)):
        return [_finding("R5", n, line)]

    # Flask: procura decorator de autenticação nas linhas vizinhas
    m = FLASK_ROUTE.match(line)
    if m and SENSITIVE_PATH.search(m.group(2)):
        window = lines[max(0, i - 3): i + 4]
        if not any(FLASK_AUTH_DECORATOR.match(l) for l in window):
            return [_finding("R5", n, line)]
    return []


# ---------------------------------------------------------------------------
# Função principal
# ---------------------------------------------------------------------------

def analyze_code(code):
    """Recebe o código como string e retorna a lista de achados."""
    findings = []
    lines = code.splitlines()

    for i, raw in enumerate(lines):
        line = raw[:MAX_LINE_LENGTH]
        n = i + 1

        # R2 antes de R1: "password" não deve ser contado duas vezes
        pwd = _check_password(line, n)
        findings += pwd
        if not pwd:
            findings += _check_secrets(line, n)

        findings += _check_sql(line, n)
        findings += _check_xss(line, n)
        findings += _check_routes(lines, i, line, n)

    findings.sort(key=lambda f: (RISK_ORDER.get(f["risk"], 9), f["line"]))
    return findings


def summarize(findings):
    return {
        "total": len(findings),
        "alto": sum(f["risk"] == "Alto" for f in findings),
        "medio": sum(f["risk"] == "Médio" for f in findings),
        "baixo": sum(f["risk"] == "Baixo" for f in findings),
    }
