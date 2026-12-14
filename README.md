# Sec Audit 3.0

O Sec Audit reúne alertas de código, dependências, infraestrutura e eventos em um painel HTML local. A análise padrão usa Python e funciona sem conta.

## Comece aqui

Baixe e extraia o repositório inteiro. Abra o terminal na pasta extraída. Use Python 3.10 ou posterior. Instale o Git para conferir arquivos de ambiente.

Escolha um projeto de sua responsabilidade. Mantenha os relatórios em uma pasta privada fora do projeto.

```sh
python3 secops.py --cwd ../meu-projeto --out ../relatorios/meu-projeto
```

Abra `report.html` na pasta de saída. Use `report.json` para integrações. O arquivo `state.json` mantém os parâmetros aprendidos, a primeira ocorrência dos alertas e as últimas 90 execuções concluídas.

Use uma pasta de saída exclusiva por projeto e conjunto de fontes. Execute apenas uma instância por pasta. Proteja relatórios e entradas. Eles podem revelar nomes, caminhos e detalhes da infraestrutura.

| Código de saída | Resultado |
| --- | --- |
| 0 | Nenhum alerta atingiu o limite nas fontes verificadas |
| 1 | Pelo menos um alerta atingiu o limite |
| 2 | Entrada inválida ou falha em uma fonte solicitada |

O limite padrão é `HIGH`. Use `--fail-on MEDIUM` para incluir alertas médios. Consulte `--help` para ver todas as opções.

## Cobertura

| Fonte | O que o scanner verifica |
| --- | --- |
| Arquivos locais | Credenciais, tokens, chaves privadas, URLs e arquivos de ambiente |
| PostgreSQL e Supabase | Segurança por linha, políticas permissivas, rotinas privilegiadas, views e armazenamento público |
| JavaScript e TypeScript | Exposição de chaves administrativas, HTML sem tratamento, operações perigosas e autenticação aparente em rotas de escrita |
| Python | Operações de risco e fluxo simples de campos sensíveis até chamadas de log |
| GitHub Actions | Permissões amplas e referências externas sem hash fixo em linhas de workflow |
| Git com Gitleaks | Possíveis segredos no histórico disponível localmente |
| Trivy | Dependências e configurações reconhecidas em arquivos do projeto ou em relatórios de imagens e infraestrutura |
| Catálogo CISA | Prioridade crítica para vulnerabilidades com exploração conhecida |
| Inventário | Portas declaradas, identidade, logs, recuperação, certificados, cabeçalhos e cookies |
| Eventos | Volumes por minuto, mudanças de privilégios, integridade e alertas de incidentes |

O painel distingue fontes ausentes de falhas. Um relatório sem alertas não comprova segurança ou conformidade. A análise estática pode errar e não acompanha todo o fluxo entre arquivos.

## Dependências e histórico

Instale [Gitleaks](https://github.com/gitleaks/gitleaks) e [Trivy](https://trivy.dev/latest/docs/target/filesystem/) para usar as opções abaixo. Use um clone completo e confiável.

Atualize a base do Trivy separadamente. Baixe o [catálogo de exploração conhecida da CISA](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) para uma pasta externa.

```sh
trivy fs --download-db-only
python3 secops.py --cwd ../meu-projeto --out ../relatorios/completo --history --trivy --kev ../kev.json
```

O comando usa a base local do Trivy. Confirme a data das bases antes da análise. Cobertura e versões corrigidas dependem dos dados disponíveis.

Para importar um relatório JSON do Trivy, substitua `--trivy` por `--trivy-json ../trivy.json`. O leitor aceita relatórios com `SchemaVersion` igual a 2.

## Inventário e eventos

Exporte o inventário dos seus controles. Use nomes de ativos sem dados pessoais. Informe os nomes dos cabeçalhos e atributos dos cookies sem valores de sessão.

Exemplo de `inventario.json` com bloco web opcional

```json
[{"name":"app","public_ports":[443],"approved_ports":[443],"mfa":true,"least_privilege":true,"backup":true,"restore_tested":true,"logging":true,"response_plan":true,"web":{"tls_valid":true,"days_left":60,"headers":["strict-transport-security","content-security-policy","x-content-type-options"],"session_cookies":[["secure","httponly","samesite"]]}}]
```

Crie um arquivo JSONL com um evento por linha. Informe o horário com fuso. Use o mesmo arquivo para um único serviço.

```json
{"time":"2026-01-01T12:00:00Z","type":"login_failed","count":2}
{"time":"2026-01-01T12:01:00Z","type":"requests","count":150}
```

O leitor também aceita linhas de logs HTTP com `EdgeStartTimestamp` em nanossegundos ou ISO 8601 e `EdgeResponseStatus` numérico.

```sh
python3 secops.py --cwd ../meu-projeto --out ../relatorios/operacao --inventory ../inventario.json --events ../eventos.jsonl --watch 300
```

O processo relê o lote completo a cada 300 segundos. Atualize o lote externamente e mantenha cada entrada abaixo de 128 MB. Use Ctrl+C para parar.

Os limites iniciais por minuto são 20 falhas de login, 10.000 requisições e 100 erros de servidor (`server_error`). Ajuste os limites ao contexto do serviço. Um pico sozinho não comprova ataque.

Os eventos `privilege_change`, `integrity_change`, `ddos_alert` e `backup_failure` geram alerta imediato durante a leitura. O scanner não bloqueia tráfego nem consulta servidores de produção.

## Aprendizado local

Use somente dados rotulados e revisados. As opções abaixo aceitam arquivos JSON externos e funcionam com `--watch`.

- `--auto amostras.json` calibra os limites de volume. Use uma lista de objetos com `type`, `count`, `alert` booleano e `split` igual a `train` ou `test`.
- Para cada tipo, forneça ao menos cinco positivos e cinco negativos por grupo. Use contagens distintas. A calibração só reduz limites se recuperar alertas nos dois grupos sem criar falsos positivos nas amostras. O piso é 25% do limite inicial.
- `--learn campos.json` aprende nomes de campos sensíveis usados em logs Python. Cada objeto contém `id` único, `key`, `sensitive` booleano e `split`. Use identificadores em maiúsculas de 4 a 64 caracteres. Nunca inclua valores secretos.
- Para cada nome, inclua dois exemplos positivos de treino e dois de teste. Um exemplo negativo impede a inclusão do nome. O limite é 256 nomes.
- `--rollback` recupera a versão anterior dos parâmetros na mesma pasta de saída. Pause o monitor antes de reverter. Retire o lote rejeitado antes de reiniciar.

O aprendizado altera dados locais. Ele não instala regras executáveis nem modifica o código. O resultado depende da qualidade dos rótulos.

## Incidentes e recuperação

Use `--tickets tarefas.json` para associar cada ID do relatório a um responsável, prazo e estado. O estado administrativo não suprime o alerta.

```json
{"ID_DO_ALERTA":{"owner":"infra","due":"2027-01-30","status":"em análise"}}
```

O painel sugere prazos de 1 dia para risco crítico, 7 para alto, 14 para médio e 30 para os demais. Ajuste os prazos à sua política.

Use `--restore arquivo --expected HASH` para conferir o SHA-256 de uma cópia já restaurada. Obtenha o hash de uma referência confiável. Teste a recuperação funcional separadamente.

## Inteligência artificial opcional

Configure sua própria chave no ambiente. O scanner prioriza `OPENROUTER_API_KEY` e aceita `OPENAI_API_KEY`. Escolha o modelo com `SEC_AUDIT_MODEL`. O provedor pode cobrar.

- `secops.py --ai` envia apenas categorias e severidades de até 30 alertas. Consulte os comentários em `report.json`. O modo contínuo não aceita essa opção.
- `sec-audit.py --ai` envia também caminhos, linhas, descrições e trechos mascarados. O mascaramento pode falhar. Use a opção somente com autorização para compartilhar esses dados.

A triagem não aplica correções nem reduz severidades.

## Scanner individual e testes

```sh
python3 sec-audit.py --cwd ../meu-projeto --json
python3 -m unittest -v
```

O scanner individual analisa a árvore de trabalho. A opção de histórico pertence ao comando integrado. Confira os arquivos pulados e as supressões justificadas no relatório individual.

O workflow em `.github/workflows/tests.yml` executa os testes e a análise local em pushes e pull requests. Nenhuma chave de provedor é necessária.
