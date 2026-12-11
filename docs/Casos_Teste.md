# Casos de Teste e Validação — Projeto CodeGuard

Este documento descreve o plano de testes funcionais, de segurança e de integração utilizados para validar o motor de regras (`backend/analyzer.py`) e a API REST (`backend/app.py`) do **CodeGuard**.

---

## 1. Ambiente e Execução

Os testes automatizados estão implementados na suíte `backend/test_analyzer.py` utilizando o módulo nativo `unittest` do Python.

- **Comando de execução:**
  ```bash
  cd backend
  python -m unittest -v test_analyzer.py
  ```
- **Critério de aprovação:** 100% dos casos de teste executados sem falhas (`OK`).

---

## 2. Testes Positivos das Regras de Segurança (Detecção de Vulnerabilidades)

Estes casos validam se o motor identifica corretamente padrões inseguros e atribui o identificador (`rule_id`), classificação de risco, referência OWASP/CWE e recomendação adequados.

| ID do Teste | Regra Alvo | Descrição do Cenário | Entrada de Teste (Código) | Resultado Esperado |
| :--- | :---: | :--- | :--- | :--- |
| **CT-01** | **R1** | Atribuição direta de chave de API em variável JavaScript | `const API_KEY = "123456";` | Achado `R1`, Risco `Alto`, CWE-798, valor mascarado no snippet (`"12**56"`). |
| **CT-02** | **R1** | Detecção de formato específico de chave de provedor (ex.: AWS, GitHub, Stripe) | `token = "ghp_1234567890abcdef1234567890abcdef1234"` | Achado `R1`, Risco `Alto`, mascaramento preservando apenas os 2 primeiros e 2 últimos caracteres. |
| **CT-03** | **R2** | Senha armazenada em texto puro em variável | `password = "admin123"` | Achado `R2`, Risco `Alto`, CWE-259, sem duplicar contagem com `R1`. |
| **CT-04** | **R3** | SQL Injection via concatenação com operador `+` | `db.query("SELECT * FROM users WHERE id=" + userInput);` | Achado `R3`, Risco `Alto`, CWE-89. |
| **CT-05** | **R3** | SQL Injection via *f-string* em Python | `cur.execute(f"SELECT * FROM u WHERE id={uid}")` | Achado `R3`, Risco `Alto`, CWE-89. |
| **CT-06** | **R3** | SQL Injection via *Template Literal* em JavaScript | ``db.query(`SELECT * FROM u WHERE id=${id}`)`` | Achado `R3`, Risco `Alto`, CWE-89. |
| **CT-07** | **R3** | SQL Injection via interpolação `%` ou `.format()` em Python | `cur.execute("SELECT * FROM u WHERE id=%s" % uid)` | Achado `R3`, Risco `Alto`, CWE-89. |
| **CT-08** | **R4** | XSS DOM-based via atribuição direta a `innerHTML` | `element.innerHTML = userInput;` | Achado `R4`, Risco `Médio`, CWE-79. |
| **CT-09** | **R4** | XSS em templates Jinja2/Django via desativação de escape | `{{ comentario_usuario \| safe }}` | Achado `R4`, Risco `Médio`, CWE-79. |
| **CT-10** | **R5** | Rota administrativa em Express sem middleware de autenticação | `app.get('/admin', (req, res) => {});` | Achado `R5`, Risco `Médio`, CWE-306. |
| **CT-11** | **R5** | Rota administrativa em Flask sem decorator de autenticação | `@app.route('/admin')\ndef admin():\n    pass` | Achado `R5`, Risco `Médio`, CWE-306. |

---

## 3. Testes Negativos (Prevenção de Falsos Positivos)

Estes casos garantem que práticas recomendadas de desenvolvimento seguro e rotas públicas não gerem alertas indevidos.

| ID do Teste | Regra Avaliada | Descrição do Cenário | Entrada de Teste (Código) | Resultado Esperado |
| :--- | :---: | :--- | :--- | :--- |
| **CT-12** | **R1** | Uso correto de variável de ambiente em JavaScript | `const API_KEY = process.env.API_KEY;` | Nenhum achado (`[]`). |
| **CT-13** | **R1 / R2** | Uso de valores de exemplo (*placeholders*) conhecidos | `password = "<your-key>"` ou `API_KEY = "changeme"` | Nenhum achado (`[]`) devido ao filtro `_is_placeholder`. |
| **CT-14** | **R2** | Leitura segura de senha via variáveis de ambiente em Python | `password = os.environ['DB_PASSWORD']` | Nenhum achado (`[]`). |
| **CT-15** | **R3** | Consulta SQL parametrizada (*Prepared Statement*) | `cur.execute('SELECT * FROM users WHERE id = %s', (uid,))` | Nenhum achado (`[]`). |
| **CT-16** | **R4** | Manipulação segura do DOM com `textContent` | `element.textContent = userInput;` | Nenhum achado (`[]`). |
| **CT-17** | **R4** | Limpeza estática de elemento com string literal vazia | `element.innerHTML = '';` | Nenhum achado (`[]`) devido ao filtro `STATIC_LITERAL`. |
| **CT-18** | **R5** | Rota administrativa em Express protegida por middleware | `app.get('/admin', authMiddleware, (req, res) => {});` | Nenhum achado (`[]`). |
| **CT-19** | **R5** | Rota administrativa em Flask protegida por decorator | `@app.route('/admin')\n@login_required\ndef admin(): pass` | Nenhum achado (`[]`). |
| **CT-20** | **R5** | Rota pública não sensível em Express | `app.get('/sobre', (req, res) => {});` | Nenhum achado (`[]`). |

---

## 4. Testes da API REST e Controles de Segurança da Aplicação

Estes casos validam o comportamento do servidor Flask (`app.py`), tratamento de erros e controles defensivos contra abuso.

| ID do Teste | Endpoint / Recurso | Cenário Testado | Ação / Requisição | Resultado Esperado |
| :--- | :---: | :--- | :--- | :--- |
| **CT-21** | `POST /analyze` | Análise de código enviado via formulário (`code`) | Envio de `code='password = "x1"'` | Status HTTP `200`, JSON contendo `summary.alto == 1` e detalhes do achado `R2`. |
| **CT-22** | `POST /analyze` | Análise via upload de arquivo válido (`file`) | Upload de `teste.js` contendo `el.innerHTML = q;` | Status HTTP `200`, campo `source` preenchido com `"teste.js"`. |
| **CT-23** | `POST /analyze` | Submissão vazia (sem arquivo e sem texto) | Envio de `code="   "` | Status HTTP `400`, mensagem de erro informativa e `findings: []`. |
| **CT-24** | `POST /analyze` | Upload de extensão não permitida | Upload de arquivo `malware.exe` | Status HTTP `400`, rejeição pelo filtro `_allowed_file`. |
| **CT-25** | `POST /analyze` | Proteção contra arquivos excessivamente grandes (DoS) | Upload de arquivo acima de `1 MB` | Status HTTP `413` (*Payload Too Large*) tratado pelo `errorhandler(413)`. |
| **CT-26** | `POST /analyze` | Proteção contra payload de texto gigante | Envio de string superior a `200.000` caracteres | Status HTTP `413` informando limite de caracteres. |
| **CT-27** | `GET /health` | Verificação de disponibilidade do serviço | Requisição `GET /health` | Status HTTP `200` com payload `{"status": "ok"}`. |
| **CT-28** | Motor Regex | Proteção contra ReDoS / travamento em linhas minificadas | Submissão de linha única com mais de `2.000` caracteres | Truncamento seguro da linha em `MAX_LINE_LENGTH = 2000` sem degradação de tempo. |