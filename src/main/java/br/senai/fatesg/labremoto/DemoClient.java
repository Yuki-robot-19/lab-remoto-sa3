package br.senai.fatesg.labremoto;

import br.senai.fatesg.labremoto.grpc.AuditServiceGrpc;
import br.senai.fatesg.labremoto.grpc.AuthServiceGrpc;
import br.senai.fatesg.labremoto.grpc.FiltroAuditoria;
import br.senai.fatesg.labremoto.grpc.LabServiceGrpc;
import br.senai.fatesg.labremoto.grpc.LoginRequest;
import br.senai.fatesg.labremoto.grpc.RegistroAuditoria;
import br.senai.fatesg.labremoto.grpc.Reserva;
import br.senai.fatesg.labremoto.grpc.ReservaRequest;
import br.senai.fatesg.labremoto.grpc.SessaoRequest;
import br.senai.fatesg.labremoto.grpc.Vazio;
import io.grpc.Grpc;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.StatusRuntimeException;
import io.grpc.TlsChannelCredentials;
import io.grpc.stub.AbstractStub;
import io.grpc.stub.MetadataUtils;

import java.io.File;
import java.util.Iterator;
import java.util.concurrent.TimeUnit;

/** Cliente de demonstracao: percorre cenarios de sucesso e de negacao e imprime o resultado de cada um. */
public final class DemoClient {
    private static final Metadata.Key<String> AUTORIZACAO =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    private interface Acao {
        String executar() throws Exception;
    }

    private final ManagedChannel canal;
    private int passo = 0;

    private DemoClient(ManagedChannel canal) {
        this.canal = canal;
    }

    public static void main(String[] args) throws Exception {
        String host = ServerMain.env("GRPC_HOST", "lab-server");
        int porta = Integer.parseInt(ServerMain.env("GRPC_PORT", "50051"));
        String certDir = ServerMain.env("CERT_DIR", "/certs");
        boolean mtls = Boolean.parseBoolean(ServerMain.env("MTLS", "true"));

        TlsChannelCredentials.Builder cred = TlsChannelCredentials.newBuilder()
                .trustManager(new File(certDir, "ca.crt"));
        if (mtls) {
            cred.keyManager(new File(certDir, "client.crt"), new File(certDir, "client.key"));
        }
        ManagedChannel canal = Grpc.newChannelBuilderForAddress(host, porta, cred.build()).build();
        try {
            new DemoClient(canal).executar();
        } finally {
            canal.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
        }
    }

    private <T extends AbstractStub<T>> T comToken(T stub, String token) {
        T s = stub;
        if (token != null) {
            Metadata md = new Metadata();
            md.put(AUTORIZACAO, "Bearer " + token);
            s = s.withInterceptors(MetadataUtils.newAttachHeadersInterceptor(md));
        }
        return s.withDeadlineAfter(15, TimeUnit.SECONDS);
    }

    private LabServiceGrpc.LabServiceBlockingStub lab(String token) {
        return comToken(LabServiceGrpc.newBlockingStub(canal), token);
    }

    private AuditServiceGrpc.AuditServiceBlockingStub audit(String token) {
        return comToken(AuditServiceGrpc.newBlockingStub(canal), token);
    }

    private String login(String usuario, String senha) {
        return AuthServiceGrpc.newBlockingStub(canal).withWaitForReady()
                .withDeadlineAfter(90, TimeUnit.SECONDS)
                .login(LoginRequest.newBuilder().setUsuario(usuario).setSenha(senha).build())
                .getToken();
    }

    private void passo(String titulo, String esperado, Acao acao) {
        System.out.printf("%n[%02d] %s%n     esperado: %s%n", ++passo, titulo, esperado);
        try {
            System.out.println("     obtido  : OK - " + acao.executar());
        } catch (StatusRuntimeException e) {
            System.out.println("     obtido  : " + e.getStatus().getCode() + " - " + e.getStatus().getDescription());
        } catch (Exception e) {
            System.out.println("     obtido  : ERRO - " + e);
        }
    }

    private void executar() throws Exception {
        System.out.println("=== LabRemoto SA3: demonstracao de autenticacao, autorizacao e auditoria ===");

        String ana = login("ana", "estudante123");       // ESTUDANTE
        String diego = login("diego", "estudante456");   // ESTUDANTE
        String bruno = login("bruno", "monitor123");     // MONITOR
        String carla = login("carla", "docente123");     // DOCENTE
        System.out.println("Tokens JWT emitidos para ana (ESTUDANTE), diego (ESTUDANTE), bruno (MONITOR) e carla (DOCENTE).");

        passo("Login com senha errada", "UNAUTHENTICATED", () -> login("ana", "senha-errada"));

        passo("Chamada sem token JWT", "UNAUTHENTICATED",
                () -> "maquinas=" + lab(null).listarMaquinas(Vazio.getDefaultInstance()).getMaquinasCount());

        String adulterado = ana.substring(0, ana.length() - 2) + (ana.endsWith("AA") ? "BB" : "AA");
        passo("Token com assinatura adulterada", "UNAUTHENTICATED",
                () -> "maquinas=" + lab(adulterado).listarMaquinas(Vazio.getDefaultInstance()).getMaquinasCount());

        passo("ana lista as maquinas (RBAC permite)", "OK",
                () -> "maquinas=" + lab(ana).listarMaquinas(Vazio.getDefaultInstance()).getMaquinasCount());

        passo("ana reserva maquina GPU (ABAC: categoria AVANCADO)", "PERMISSION_DENIED",
                () -> reservar(ana, "VM-GPU-01", 60).getId());

        passo("ana reserva 150 min (ABAC: limite do estudante = 120)", "PERMISSION_DENIED",
                () -> reservar(ana, "VM-LINUX-01", 150).getId());

        final String[] reservaAna = new String[1];
        passo("ana reserva VM-LINUX-01 por 60 min", "OK", () -> {
            Reserva r = reservar(ana, "VM-LINUX-01", 60);
            reservaAna[0] = r.getId();
            return r.getId() + " " + r.getEstado();
        });

        passo("diego reserva a mesma maquina no mesmo horario", "ALREADY_EXISTS",
                () -> reservar(diego, "VM-LINUX-01", 60).getId());

        passo("diego tenta iniciar a reserva da ana (ABAC: titular)", "PERMISSION_DENIED",
                () -> lab(diego).iniciarSessao(SessaoRequest.newBuilder().setReservaId(reservaAna[0]).build()).getEstado().name());

        passo("ana inicia a propria sessao", "OK",
                () -> lab(ana).iniciarSessao(SessaoRequest.newBuilder().setReservaId(reservaAna[0]).build()).getEstado().name());

        passo("ana tenta listar sessoes ativas (RBAC: so monitor/docente)", "PERMISSION_DENIED",
                () -> "sessoes=" + lab(ana).listarSessoesAtivas(Vazio.getDefaultInstance()).getSessoesCount());

        passo("bruno (monitor) lista as sessoes ativas", "OK",
                () -> "sessoes=" + lab(bruno).listarSessoesAtivas(Vazio.getDefaultInstance()).getSessoesCount());

        passo("diego tenta encerrar a sessao da ana (ABAC)", "PERMISSION_DENIED",
                () -> lab(diego).encerrarSessao(SessaoRequest.newBuilder().setReservaId(reservaAna[0]).build()).getEstado().name());

        passo("bruno (monitor) encerra a sessao da ana", "OK",
                () -> lab(bruno).encerrarSessao(SessaoRequest.newBuilder().setReservaId(reservaAna[0]).build()).getEstado().name());

        passo("ana tenta consultar a auditoria (RBAC: so docente)", "PERMISSION_DENIED",
                () -> "registros=" + contar(audit(ana).consultar(FiltroAuditoria.getDefaultInstance())));

        passo("carla (docente) consulta os 12 ultimos registros de auditoria (server streaming)", "OK", () -> {
            Iterator<RegistroAuditoria> it = audit(carla)
                    .consultar(FiltroAuditoria.newBuilder().setLimite(12).build());
            StringBuilder sb = new StringBuilder();
            while (it.hasNext()) {
                RegistroAuditoria r = it.next();
                sb.append(String.format("%n       #%d %s %-6s %-9s %-44s %-8s %s",
                        r.getSeq(), r.getTimestampUtc(), r.getUsuario(), r.getPapel(),
                        r.getOperacao(), r.getResultado(), r.getHash().substring(0, 10)));
            }
            return "registros recebidos:" + sb;
        });

        passo("carla verifica a integridade da cadeia de hashes", "OK, integra=true", () -> {
            var v = audit(carla).verificarIntegridade(Vazio.getDefaultInstance());
            return "integra=" + v.getIntegra() + ", registros=" + v.getRegistros();
        });

        System.out.println("\n=== Fim da demonstracao ===");
    }

    private Reserva reservar(String token, String maquina, int minutos) {
        return lab(token).reservarMaquina(ReservaRequest.newBuilder()
                .setMaquinaId(maquina).setDuracaoMinutos(minutos).build());
    }

    private static int contar(Iterator<RegistroAuditoria> it) {
        int n = 0;
        while (it.hasNext()) {
            it.next();
            n++;
        }
        return n;
    }
}
