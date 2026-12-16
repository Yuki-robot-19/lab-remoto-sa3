# LabRemoto SA3: autenticação, autorização e auditoria com gRPC

Protótipo da **Opção 7** da atividade de recuperação de Desenvolvimento de Sistemas Distribuídos
(Faculdade SENAI Fatesg, ADS): serviço SA3 em Java com gRPC que controla o acesso de **estudantes,
monitores e docentes** a laboratórios virtuais remotos.

**Autor:** Gabriel Ribeiro de Souza

## O que o projeto implementa

| Requisito SA3 | Como foi feito |
|---|---|
| Comunicação gRPC + Protocol Buffers | `src/main/proto/lab.proto` com 3 serviços (`AuthService`, `LabService`, `AuditService`); chamadas unárias e **server streaming** (`AuditService.Consultar`) |
| Autenticação | `AuthService.Login` emite **JWT HS256**; `AuthenticationInterceptor` valida assinatura, emissor e expiração a partir do metadado `authorization: Bearer <token>` |
| Autorização RBAC | `AuthorizationInterceptor` + matriz em `Politicas.java` (papéis `ESTUDANTE`, `MONITOR`, `DOCENTE`; **default deny**) |
| Autorização ABAC | `LabServiceImpl`: categoria da máquina × papel, duração máxima por papel, janela de horário agendada, titularidade da reserva |
| Auditoria | `AuditInterceptor` grava **um registro por chamada** (sucesso, negação ou falha) em `audit.jsonl`: relógio lógico (`seq`) + UTC, usuário, papel, operação, recurso, resultado, IP/nó de origem e **encadeamento de hashes SHA-256** (adulteração é detectada) |
| Transporte seguro | **TLS** no canal e **mTLS** (cliente também apresenta certificado; `MTLS=true` por padrão) |
| Empacotamento | `Dockerfile` multi-stage, `docker-compose.yml` com rede interna isolada, volumes para certificados e auditoria |

## Como executar

Requisito: **Docker** com Docker Compose v2. (Não precisa instalar Java nem Maven.)

```bash
docker compose up --build
```

O Compose executa, nesta ordem: `gen-certs` (cria a CA e os certificados de servidor e cliente) →
`lab-server` (serviço SA3) → `lab-client` (demonstração). O cliente imprime 17 cenários, cada um com
o resultado **esperado** e o **obtido**, e termina.

Para limpar tudo (inclusive a auditoria e os certificados):

```bash
docker compose down -v
```

Para ver a trilha de auditoria bruta (cada linha é um registro JSON):

```bash
docker compose exec lab-server cat /data/audit.jsonl
```

> Se rodar `docker compose up` mais de uma vez sem `down -v`, a trilha de auditoria **continua** de onde parou
> (a cadeia de hashes é retomada), enquanto as reservas em memória recomeçam do zero.

### Executar sem Docker (opcional)

Requisitos: JDK 17+, Maven 3.9+, OpenSSL.

```bash
sh scripts/gen-certs.sh ./certs
mvn -q package
export JWT_SECRET="um-segredo-com-no-minimo-32-caracteres-123"
export CERT_DIR=./certs AUDIT_FILE=./data/audit.jsonl
java -cp target/labremoto-sa3.jar br.senai.fatesg.labremoto.ServerMain &
GRPC_HOST=localhost java -cp target/labremoto-sa3.jar br.senai.fatesg.labremoto.DemoClient
```

Testes unitários (cadeia de auditoria e JWT): `mvn test`.

## Usuários de demonstração

| Usuário | Senha | Papel |
|---|---|---|
| ana | estudante123 | ESTUDANTE |
| diego | estudante456 | ESTUDANTE |
| bruno | monitor123 | MONITOR |
| carla | docente123 | DOCENTE |

Senhas armazenadas com PBKDF2-HMAC-SHA256 (120 mil iterações, sal individual). Credenciais e segredo JWT
são **apenas de demonstração**.

## Política de acesso

**RBAC (interceptador):**

| Operação | ESTUDANTE | MONITOR | DOCENTE |
|---|:-:|:-:|:-:|
| `AuthService/Login` (pública) | sim | sim | sim |
| `LabService/ListarMaquinas` | sim | sim | sim |
| `LabService/ReservarMaquina` | sim* | sim* | sim* |
| `LabService/IniciarSessao` | sim* | sim* | sim* |
| `LabService/EncerrarSessao` | sim* | sim* | sim* |
| `LabService/ListarSessoesAtivas` | não | sim | sim |
| `AuditService/Consultar` | não | não | sim |
| `AuditService/VerificarIntegridade` | não | não | sim |

\* sujeito às regras ABAC abaixo.

**ABAC (serviço):**

| Regra | Atributos |
|---|---|
| Máquina `AVANCADO` (GPU) só para monitor/docente | recurso (categoria) × sujeito (papel) |
| Duração da reserva: 15 min até 120 (estudante), 240 (monitor), 480 (docente) | sujeito (papel) |
| Reserva começa no máximo 5 min no passado e até 7 dias à frente | ambiente (tempo) |
| Somente o titular inicia a sessão, e só dentro da janela agendada (±5 min) | sujeito × recurso × ambiente (tempo) |
| Encerrar sessão: titular **ou** monitor/docente | sujeito × recurso |
| Sem sobreposição de reservas na mesma máquina | estado do recurso |

## Ordem dos interceptadores

No gRPC-Java o **último** interceptador adicionado ao servidor é o **primeiro** a executar:

```
Cliente --TLS/mTLS--> [1] AuditInterceptor -> [2] AuthenticationInterceptor (JWT) -> [3] AuthorizationInterceptor (RBAC) -> serviço (ABAC)
```

O `AuditInterceptor` é o mais externo para que **toda** tentativa seja registrada, inclusive as recusadas
nas etapas 2 e 3.

## Estrutura

```
.
├── Dockerfile
├── docker-compose.yml
├── pom.xml
├── scripts/gen-certs.sh                  # CA + certificados (mTLS)
└── src
    ├── main/proto/lab.proto              # contrato Protocol Buffers
    ├── main/java/br/senai/fatesg/labremoto
    │   ├── ServerMain.java               # servidor (TLS/mTLS, interceptadores)
    │   ├── DemoClient.java               # cliente de demonstração
    │   ├── audit/                        # AuditLog (hash encadeado), AuditEntry
    │   ├── interceptor/                  # Audit, Authentication (JWT), Authorization (RBAC)
    │   ├── security/                     # JwtService, UserStore, Papel, Politicas, SecurityContext
    │   └── service/                      # AuthServiceImpl, LabServiceImpl (ABAC), AuditServiceImpl
    └── test/java/br/senai/fatesg/labremoto   # AuditLogTest, JwtServiceTest
```

## Limitações conhecidas

- Usuários e reservas ficam em memória (não há banco de dados); só a auditoria é persistida.
- O JWT usa chave simétrica compartilhada (HS256) e não há revogação de tokens antes da expiração.
- A cadeia de hashes detecta alteração ou remoção de registros do meio da trilha, mas **não** o truncamento
  do final do arquivo; para isso seria preciso ancorar o último hash em um sistema externo.
- A auditoria roda no mesmo processo do serviço; em produção seria um serviço separado, com armazenamento WORM.
- Os certificados são autoassinados e gerados na subida do Compose (uso didático).
