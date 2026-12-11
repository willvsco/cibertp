# CodeGuard — Ferramenta de Apoio à Revisão de Código Seguro

O **CodeGuard** é uma aplicação web de análise estática leve orientada à segurança de aplicações (AppSec). Seu objetivo é auxiliar desenvolvedores, estudantes e equipes a identificar padrões inseguros e vulnerabilidades comuns diretamente no código-fonte antes que se tornem falhas exploráveis, fornecendo uma camada inicial de revisão baseada em regras explicáveis e alinhadas às boas práticas de Secure SDLC, OWASP Top 10 e CWE.

---

## Índice

- [Visão Geral e Problema](#visão-geral-e-problema)
- [Funcionalidades](#funcionalidades)
- [Arquitetura da Solução](#arquitetura-da-solução)
- [Tecnologias Utilizadas](#tecnologias-utilizadas)
- [Regras de Segurança Implementadas](#regras-de-segurança-implementadas)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Como Executar o Projeto](#como-executar-o-projeto)
- [Executando os Testes Automatizados](#executando-os-testes-automatizados)
- [Exemplos de Uso e Demonstração](#exemplos-de-uso-e-demonstração)
- [Escopo e Limitações](#escopo-e-limitações)
- [Equipe](#equipe)

---

## Visão Geral e Problema

Muitas vulnerabilidades críticas em aplicações surgem a partir de erros simples de implementação durante o desenvolvimento, tais como credenciais expostas no código, falta de sanitização de entradas e ausência de controle de acesso em rotas.

Nem todas as equipes dispõem de ferramentas corporativas complexas de SAST (*Static Application Security Testing*) ou especialistas dedicados em segurança. O **CodeGuard** preenche essa lacuna oferecendo uma interface acessível para inspeção rápida de trechos ou arquivos de código, classificando os riscos encontrados e apresentando recomendações práticas de correção.

---

## Funcionalidades

- **Colagem Direta de Código:** Área de texto dedicada para inserção e análise rápida de trechos de código-fonte (limite de até 200.000 caracteres por submissão).
- **Upload de Arquivos:** Suporte ao envio de arquivos de código diretamente pela interface web (limite de 1 MB e validação estrita de extensões permitidas como `.py`, `.js`, `.ts`, `.php`, `.java`, `.html`, `.sql`, `.env`, entre outras).
- **Motor de Análise Baseado em Regras:** Varredura automatizada linha a linha utilizando expressões regulares (Regex) pré-definidas.
- **Mascaramento de Segredos:** Ocultação parcial automática de chaves e senhas detectadas no trecho retornado (`snippet`) para evitar reexposição de dados sensíveis no relatório.
- **Classificação de Risco e Mapeamento:** Categorização dos achados por severidade (`Alto`, `Médio`, `Baixo`) acompanhada da referência **OWASP Top 10 (2021)** e **CWE**.
- **Relatório Visual com Sugestões de Correção:** Exibição detalhada de cada vulnerabilidade detectada, número da linha, origem e orientações práticas de remediação.

---

## Arquitetura da Solução

O sistema segue uma arquitetura cliente-servidor desacoplada, comunicando-se via requisições HTTP e payloads JSON:

1. **Frontend:** Recebe o código (digitado ou via upload de arquivo) e envia em formato `multipart/form-data` para a API.
2. **API Backend (Flask):** Expõe os endpoints `POST /analyze` e `GET /health`, valida tamanho e extensão dos arquivos, aplica cabeçalhos de segurança (`X-Content-Type-Options: nosniff` e controle de CORS) e encaminha o conteúdo ao motor de análise.
3. **Motor de Regras (`analyzer.py`):** Processa o código linha a linha contra o conjunto de assinaturas Regex, filtra falsos positivos óbvios (como placeholders) e ordena os achados por criticidade.
4. **Retorno JSON:** A API devolve o resumo estatístico (`summary`) e a lista de achados (`findings`) estruturados para renderização na interface.

---

## Tecnologias Utilizadas

- **Frontend:** HTML5, CSS3, JavaScript
- **Backend:** Python 3, Flask (`>=3.0,<4`)
- **Motor de Análise:** Expressões Regulares (`re` / Regex)
- **Testes Automatizados:** `unittest` (biblioteca padrão do Python)

---

## Regras de Segurança Implementadas

O motor de regras do CodeGuard detecta os seguintes padrões inseguros:

| ID | Regra | Nível de Risco | Referência OWASP / CWE | Descrição do Problema | Recomendação de Correção |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **R1** | **Segredo Hardcoded** | Alto | A07:2021 / CWE-798 | Chaves de API, tokens ou chaves privadas definidos diretamente no código-fonte ou formatos conhecidos (AWS, GitHub, Google, Stripe, PEM). | Utilizar variáveis de ambiente ou cofre de segredos e revogar a chave exposta. |
| **R2** | **Senha em Texto Puro** | Alto | A07:2021 / CWE-259 | Credenciais e senhas armazenadas de forma literal no código (`password`, `passwd`, `pwd`, `senha`). | Utilizar armazenamento seguro e variáveis de ambiente; senhas de usuários devem usar hash (`bcrypt`/`Argon2`). |
| **R3** | **Possível SQL Injection** | Alto | A03:2021 / CWE-89 | Concatenação ou interpolação direta de entradas do usuário em consultas SQL (`+`, template literals, f-strings, `%`, `.format()`). | Utilizar consultas parametrizadas (*Prepared Statements*) ou um ORM. |
| **R4** | **Possível XSS** | Médio | A03:2021 / CWE-79 | Dados renderizados como HTML sem sanitização (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, filtro `\| safe`). | Utilizar `textContent` ou biblioteca de sanitização (ex.: DOMPurify). |
| **R5** | **Endpoint Sem Proteção** | Médio | A01:2021 / CWE-306 | Rotas sensíveis (`/admin`, `/dashboard`, `/config`, `/user`, etc.) em Express ou Flask sem middleware ou decorator de autenticação. | Adicionar middleware ou decorator de autenticação e verificar autorização. |

---

## Estrutura do Projeto

```text
cibertp/
├── frontend/
│   ├── index.html          # Estrutura principal da interface web
│   ├── style.css           # Estilização e layout da aplicação
│   └── app.js              # Lógica de captura de código, upload e consumo da API
├── backend/
│   ├── app.py              # Servidor Flask, endpoints (/analyze, /health) e CORS
│   ├── analyzer.py         # Motor de análise e regras baseadas em Regex (R1 a R5)
│   ├── test_analyzer.py    # Suíte de testes unitários e de integração da API
│   └── requirements.txt    # Dependências Python do backend
├── docs/
│   ├── Relatorio.md        # Relatório técnico e acadêmico do projeto
│   └── Casos_Teste.md      # Casos de teste e validação das regras
└── README.md               # Documentação principal do repositório
```

---

## Como Executar o Projeto

### Pré-requisitos
- Python 3.8 ou superior instalado
- Navegador web moderno

### Passo a Passo

```bash
# 1. Acesse a pasta do backend
cd backend

# 2. Crie e ative um ambiente virtual (opcional, mas recomendado)
python -m venv venv
# No Windows:
venv\Scripts\activate
# No Linux/macOS:
source venv/bin/activate

# 3. Instale as dependências
pip install -r requirements.txt

# 4. Inicie o servidor Flask
python app.py
```

A aplicação completa (API e Frontend integrado) estará acessível no navegador em:
`http://127.0.0.1:5000/`

*(Opcional)* Caso deseje servir o frontend separadamente utilizando a extensão **Live Server** do VS Code (porta `5500`) ou abrindo o `frontend/index.html` diretamente no navegador, o backend já possui configuração de CORS habilitada para essas origens.

---

## Executando os Testes Automatizados

O projeto conta com uma suíte de testes automatizados em `backend/test_analyzer.py` cobrindo todas as regras de detecção, prevenção de falsos positivos, mascaramento de segredos e respostas da API HTTP. Para executá-la:

```bash
cd backend
python -m unittest test_analyzer.py
```

---

## Exemplos de Uso e Demonstração

Abaixo estão exemplos de trechos vulneráveis que podem ser testados na ferramenta:

### Caso 1: Exposição de Chave de API (R1)
**Entrada:**
```javascript
const API_KEY = "123456";
```
**Resultado Esperado:**
- **Achado:** Segredo Hardcoded (`R1` — Risco: Alto)
- **Snippet Retornado:** `const API_KEY = "12**56";`
- **Correção:** Utilizar variáveis de ambiente ou um cofre de segredos e revogar a chave exposta.

### Caso 2: Vulnerabilidade de XSS (R4)
**Entrada:**
```javascript
element.innerHTML = userInput;
```
**Resultado Esperado:**
- **Achado:** Possível XSS (`R4` — Risco: Médio)
- **Correção:** Utilizar `textContent` ou biblioteca de sanitização (ex.: DOMPurify).

### Caso 3: Concatenação em Consulta SQL (R3)
**Entrada:**
```javascript
db.query("SELECT * FROM users WHERE id=" + userInput);
```
**Resultado Esperado:**
- **Achado:** Possível SQL Injection (`R3` — Risco: Alto)
- **Correção:** Utilizar consultas parametrizadas (prepared statements) ou um ORM.

---

## Escopo e Limitações

Por se tratar de uma ferramenta educacional e de triagem inicial, o **CodeGuard** possui escopo bem definido e **não** contempla:
- Análise semântica profunda ou geração de AST (*Abstract Syntax Tree*);
- Uso de Inteligência Artificial ou modelos de Machine Learning;
- Análise dinâmica de aplicações (DAST);
- Integração nativa com repositórios GitHub ou pipelines CI/CD DevSecOps;
- Substituição de ferramentas industriais completas de SAST.

---

## Equipe

- **William Jeremias Vasconcelos Souza (22351933)** — Desenvolvimento Frontend
- **Íris Camille Esteves Guimarães (22450969)** — Desenvolvimento Backend (API Flask e Motor de Regras)
- **Airton Nascimento da Silveira Filho (22351218)** — Engenharia de Regras de Segurança e Documentação
