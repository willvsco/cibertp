# CodeGuard — Ferramenta de Apoio à Revisão de Código Seguro

O **CodeGuard** é uma aplicação web de análise estática leve orientada à segurança de aplicações (AppSec). Seu objetivo é auxiliar desenvolvedores, estudantes e equipes a identificar padrões inseguros e vulnerabilidades comuns diretamente no código-fonte antes que se tornem falhas exploráveis, fornecendo uma camada inicial de revisão baseada em regras explicáveis e alinhadas às boas práticas de Secure SDLC e OWASP Top 10.

---

## Índice

- [Visão Geral e Problema](#visão-geral-e-problema)
- [Funcionalidades](#funcionalidades)
- [Arquitetura da Solução](#arquitetura-da-solução)
- [Tecnologias Utilizadas](#tecnologias-utilizadas)
- [Regras de Segurança Implementadas](#regras-de-segurança-implementadas)
- [Estrutura do Projeto](#estrutura-do-projeto)
- [Como Executar o Projeto](#como-executar-o-projeto)
- [Exemplos de Uso e Demonstração](#exemplos-de-uso-e-demonstração)
- [Escopo e Limitações](#escopo-e-limitações)
- [Equipe](#equipe)

---

## Visão Geral e Problema

Muitas vulnerabilidades críticas em aplicações surgem a partir de erros simples de implementação durante o desenvolvimento, tais como credenciais expostas no código, falta de sanitização de entradas e ausência de controle de acesso em rotas.

Nem todas as equipes dispõem de ferramentas corporativas complexas de SAST (*Static Application Security Testing*) ou especialistas dedicados em segurança. O **CodeGuard** preenche essa lacuna oferecendo uma interface acessível para inspeção rápida de trechos ou arquivos de código, classificando os riscos encontrados e apresentando recomendações práticas de correção.

---

## Funcionalidades

- **Colagem Direta de Código:** Área de texto dedicada para inserção e análise rápida de trechos de código-fonte.
- **Upload de Arquivos:** Suporte ao envio de arquivos de código diretamente pela interface web.
- **Motor de Análise Baseado em Regras:** Varredura automatizada utilizando expressões regulares (Regex) pré-definidas.
- **Classificação de Risco:** Categorização dos achados por nível de severidade (Alto e Médio).
- **Relatório Visual com Sugestões de Correção:** Exibição detalhada de cada vulnerabilidade detectada acompanhada de orientações de remediação.

---

## Arquitetura da Solução

O sistema segue uma arquitetura cliente-servidor desacoplada, comunicando-se via requisições HTTP e payloads JSON:

1. **Frontend:** Recebe o código (digitado ou via upload de arquivo) e envia para a API.
2. **API Backend (Flask):** Expõe o endpoint `POST /analyze`, recebe o conteúdo e o encaminha ao motor de análise.
3. **Motor de Regras (Regex):** Processa o código contra o conjunto de assinaturas de vulnerabilidades.
4. **Retorno JSON:** A API devolve os achados estruturados (regra violada, nível de risco, descrição e correção) para renderização na tela de resultados.

---

## Tecnologias Utilizadas

- **Frontend:** HTML5, CSS3, JavaScript
- **Backend:** Python 3, Flask
- **Motor de Análise:** Expressões Regulares (`re` / Regex)

---

## Regras de Segurança Implementadas

O motor de regras do CodeGuard detecta os seguintes padrões inseguros:

| ID | Regra | Nível de Risco | Descrição do Problema | Recomendação de Correção |
| :--- | :--- | :---: | :--- | :--- |
| **CG-01** | **Segredos Hardcoded** | Alto | Chaves de API ou tokens definidos diretamente no código-fonte (ex.: `const API_KEY = "123456"`). | Utilizar variáveis de ambiente (`.env`) ou cofres de segredos. |
| **CG-02** | **Senha em Texto Puro** | Alto | Credenciais e senhas armazenadas de forma literal no código (ex.: `password = "admin123"`). | Utilizar variáveis de ambiente e mecanismos seguros de armazenamento/hash. |
| **CG-03** | **Possível SQL Injection** | Alto | Concatenação direta de entradas do usuário na construção de queries SQL. | Utilizar consultas parametrizadas (*Prepared Statements*) ou ORMs seguros. |
| **CG-04** | **Possível XSS (Cross-Site Scripting)** | Médio | Inserção de dados não sanitizados diretamente no DOM (ex.: `element.innerHTML = userInput`). | Utilizar `textContent` ou bibliotecas confiáveis de sanitização HTML. |
| **CG-05** | **Endpoint Sem Proteção** | Médio | Definição de rotas sensíveis (ex.: `/admin`) sem middleware aparente de autenticação/autorização. | Adicionar middlewares de verificação de sessão, token e controle de acesso. |

---

## Estrutura do Projeto

```text
cibertp/
├── frontend/
│   ├── index.html          # Estrutura principal da interface web
│   ├── style.css           # Estilização e layout da aplicação
│   └── app.js              # Lógica de captura de código, upload e consumo da API
├── backend/
│   ├── app.py              # Servidor Flask e definição do endpoint POST /analyze
│   ├── analyzer.py         # Motor de análise e regras baseadas em Regex
│   └── requirements.txt    # Dependências Python do backend
├── docs/
│   ├── Relatorio.docx      # Relatório técnico e acadêmico do projeto
│   ├── Apresentacao.pptx   # Slides de apresentação da solução
│   └── Casos_Teste.md      # Casos de teste e validação das regras
└── README.md               # Documentação principal do repositório