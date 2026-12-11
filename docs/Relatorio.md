# Relatório Técnico — Projeto CodeGuard
**Ferramenta de Apoio à Revisão de Código Seguro**

---

## 1. Introdução

A segurança de aplicações (*Application Security* — AppSec) tornou-se um requisito indispensável no ciclo de vida de desenvolvimento de software (*Secure SDLC*). Falhas recorrentes na escrita do código-fonte, como exposição de credenciais, ausência de higienização de entradas e falhas de controle de acesso, figuram consistentemente entre as principais causas de incidentes de segurança cibernética.

Embora existam ferramentas corporativas robustas de análise estática de código (*Static Application Security Testing* — SAST), sua complexidade de configuração e curva de aprendizado frequentemente afastam desenvolvedores iniciantes, estudantes e pequenas equipes da prática regular de revisão segura.

Nesse contexto, foi desenvolvido o **CodeGuard**: uma aplicação web leve, acessível e didática voltada à inspeção inicial de código-fonte. A ferramenta identifica padrões inseguros por meio de regras explicáveis baseadas em expressões regulares, classifica a severidade dos riscos e apresenta recomendações objetivas de correção alinhadas aos padrões **OWASP Top 10 (2021)** e **CWE (*Common Weakness Enumeration*)**.

---

## 2. Objetivos

### 2.1 Objetivo Geral
Desenvolver uma ferramenta web capaz de analisar trechos de código-fonte ou arquivos enviados pelo usuário, detectando vulnerabilidades comuns por meio de regras pré-definidas e fornecendo orientações claras para remediação.

### 2.2 Objetivos Específicos
- Implementar um motor de análise estática determinístico baseado em expressões regulares para cinco categorias críticas de falhas de segurança;
- Relacionar cada achado técnico às categorias do **OWASP Top 10 (2021)** e identificadores **CWE**;
- Disponibilizar uma interface web intuitiva que suporte tanto a colagem direta de código quanto o upload de arquivos;
- Aplicar práticas de desenvolvimento seguro na própria construção da ferramenta (validação de arquivos, limites de payload, mascaramento de segredos e cabeçalhos HTTP defensivos).

---

## 3. Fundamentação Teórica e Mapeamento OWASP / CWE

As regras implementadas no motor do CodeGuard foram projetadas para cobrir vulnerabilidades amplamente documentadas pela comunidade de segurança:

1. **Segredos Hardcoded (`R1`) — OWASP A07:2021 (*Identification and Authentication Failures*) / CWE-798:**
   A inclusão de chaves de API, tokens de acesso ou chaves privadas diretamente no código-fonte expõe ativos críticos a qualquer pessoa com acesso ao repositório. A remediação exige a externalização dessas credenciais para variáveis de ambiente ou cofres de segredos (*Secret Managers*).

2. **Senha em Texto Puro (`R2`) — OWASP A07:2021 (*Identification and Authentication Failures*) / CWE-259:**
   O armazenamento literal de senhas no código viola princípios básicos de confidencialidade e gestão de credenciais. Senhas de configuração devem residir em variáveis de ambiente, enquanto senhas de usuários devem ser armazenadas exclusivamente sob funções de hash criptográfico resistentes (como `bcrypt` ou `Argon2`).

3. **Possível SQL Injection (`R3`) — OWASP A03:2021 (*Injection*) / CWE-89:**
   A concatenação ou interpolação direta de entradas não confiáveis na construção de comandos SQL permite que um atacante altere a estrutura semântica da consulta, podendo extrair, modificar ou destruir dados. A mitigação padrão consiste no uso de consultas parametrizadas (*Prepared Statements*) ou camadas de abstração seguras (ORMs).

4. **Possível Cross-Site Scripting / XSS (`R4`) — OWASP A03:2021 (*Injection*) / CWE-79:**
   A injeção de dados provenientes do usuário em *sinks* que interpretam HTML (como `innerHTML` ou filtros que desativam o escape automático em motores de template) possibilita a execução de scripts maliciosos no navegador da vítima. A prevenção requer a manipulação textual segura (`textContent`) ou o uso de sanitizadores reconhecidos (como `DOMPurify`).

5. **Endpoint Sem Proteção (`R5`) — OWASP A01:2021 (*Broken Access Control*) / CWE-306:**
   A exposição de rotas administrativas ou sensíveis sem a presença de middlewares ou decoradores de autenticação permite o acesso não autorizado a funcionalidades restritas. O controle deve ser imposto explicitamente na definição da rota por meio de verificação de sessão, tokens e políticas de autorização.

---

## 4. Arquitetura e Implementação

O **CodeGuard** foi estruturado de forma modular, separando a camada de apresentação, a interface de programação (API) e o núcleo de análise:

### 4.1 Frontend (`frontend/`)
Desenvolvido com tecnologias web padrão (**HTML5**, **CSS3** e **JavaScript** puro), oferece um campo de texto para inserção rápida de código e um seletor para upload de arquivos. Ao acionar a análise, o cliente envia os dados via `multipart/form-data` para o backend e renderiza dinamicamente o sumário quantitativo (total de achados por nível de risco) e os cartões individuais contendo linha, trecho afetado, classificação OWASP/CWE e instrução de correção.

### 4.2 Backend e API REST (`backend/app.py`)
Construído em Python utilizando o microframework **Flask**, expõe o endpoint principal `POST /analyze` e o endpoint de monitoramento `GET /health`. Além de orquestrar o processamento, a API implementa controles defensivos próprios:
- **Lista de Permissões (*Allowlist*) de Extensões:** Aceita apenas extensões de código e configuração pertinentes (`.py`, `.js`, `.ts`, `.php`, `.java`, `.cs`, `.rb`, `.go`, `.html`, `.sql`, `.env`, `.json`, `.yml`, entre outras), bloqueando binários ou arquivos arbitrários;
- **Controle de Tamanho:** Limita uploads a `1 MB` (`MAX_CONTENT_LENGTH`) e trechos de texto a `200.000` caracteres, prevenindo negação de serviço por exaustão de memória;
- **Cabeçalhos de Segurança e CORS:** Restringe origens permitidas via `Access-Control-Allow-Origin`, define `X-Content-Type-Options: nosniff` e mantém o modo `debug` do Flask desativado por padrão para evitar execução remota de código via debugger.

### 4.3 Motor de Regras (`backend/analyzer.py`)
O módulo `analyzer.py` executa a leitura linha a linha do código submetido (com truncamento preventivo de linhas acima de `2.000` caracteres para mitigar riscos de *ReDoS* em arquivos minificados). Entre os diferenciais técnicos implementados destacam-se:
- **Priorização de Regras:** A regra `R2` (Senha em Texto Puro) é avaliada antes de `R1` (Segredo Hardcoded) na mesma linha para evitar duplicidade de alertas sobre uma mesma variável de senha;
- **Redução de Falsos Positivos:** Ignora valores de exemplo óbvios (`changeme`, `<your-key>`, `${VAR}`), atribuições estáticas seguras (`innerHTML = ''`) e concentra a verificação de rotas sem autenticação em caminhos sensíveis (`/admin`, `/dashboard`, `/config`, `/user`, entre outros);
- **Mascaramento de Dados Sensíveis:** Antes de devolver o trecho vulnerável (`snippet`) no JSON de resposta, a função `_mask_secret` substitui os caracteres centrais da chave ou senha por asteriscos (`*`), impedindo que o relatório gerado reexponha segredos reais em tela ou logs.

---

## 5. Validação e Testes

A confiabilidade do sistema foi verificada por meio de uma suíte de testes automatizados (`backend/test_analyzer.py`) escrita com o framework `unittest`. Os testes validaram:
1. A detecção correta das 5 regras (`R1` a `R5`) em múltiplas sintaxes (JavaScript e Python);
2. A ausência de falsos positivos em códigos que seguem boas práticas (uso de variáveis de ambiente, consultas parametrizadas, `textContent` e decorators/middlewares de autenticação);
3. O mascaramento efetivo de credenciais no retorno JSON;
4. O comportamento adequado dos códigos de status HTTP (`200`, `400`, `413`) na API Flask.

O detalhamento completo dos cenários avaliados encontra-se registrado no documento `docs/Casos_Teste.md`.

---

## 6. Escopo e Limitações Técnicas

Por adotar uma abordagem baseada em expressões regulares (*pattern matching* léxico linha a linha) sem construção de árvore sintática abstrata (*AST*) ou análise de fluxo de dados (*Taint Analysis*), o CodeGuard possui limitações conhecidas:
- **Análise restrita ao escopo local da linha:** Concatenações ou atribuições de variáveis distribuídas em múltiplas linhas distantes podem não ser correlacionadas;
- **Ausência de análise semântica:** O motor não interpreta o contexto de execução ou tipos de dados em tempo de compilação/execução;
- **Coexistência com ferramentas profissionais:** O CodeGuard atua como mecanismo educativo e de triagem inicial (*shift-left* rápido), não substituindo soluções industriais completas de SAST ou auditorias manuais especializadas.

---

## 7. Conclusão

O **CodeGuard** cumpriu integralmente os objetivos estabelecidos no planejamento, entregando uma solução funcional, modular e documentada para apoio à revisão de código seguro. A integração entre uma interface acessível, uma API protegida contra abusos básicos e um motor de regras transparente permite que desenvolvedores visualizem de forma imediata o impacto de más práticas de codificação e aprendam como corrigi-las segundo os padrões da indústria.