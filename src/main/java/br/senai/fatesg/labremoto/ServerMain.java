package br.senai.fatesg.labremoto;

import br.senai.fatesg.labremoto.audit.AuditLog;
import br.senai.fatesg.labremoto.interceptor.AuditInterceptor;
import br.senai.fatesg.labremoto.interceptor.AuthenticationInterceptor;
import br.senai.fatesg.labremoto.interceptor.AuthorizationInterceptor;
import br.senai.fatesg.labremoto.security.JwtService;
import br.senai.fatesg.labremoto.security.UserStore;
import br.senai.fatesg.labremoto.service.AuditServiceImpl;
import br.senai.fatesg.labremoto.service.AuthServiceImpl;
import br.senai.fatesg.labremoto.service.LabServiceImpl;
import io.grpc.Grpc;
import io.grpc.Server;
import io.grpc.TlsServerCredentials;

import java.io.File;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Clock;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

public final class ServerMain {
    private static final Logger LOG = Logger.getLogger(ServerMain.class.getName());

    static String env(String nome, String padrao) {
        String v = System.getenv(nome);
        return (v == null || v.isBlank()) ? padrao : v;
    }

    public static void main(String[] args) throws Exception {
        int porta = Integer.parseInt(env("GRPC_PORT", "50051"));
        String segredo = env("JWT_SECRET", null);
        if (segredo == null) {
            throw new IllegalStateException("Defina a variavel de ambiente JWT_SECRET (>= 32 caracteres)");
        }
        String certDir = env("CERT_DIR", "/certs");
        boolean mtls = Boolean.parseBoolean(env("MTLS", "true"));
        Path arquivoAuditoria = Path.of(env("AUDIT_FILE", "/data/audit.jsonl"));
        String noId = env("NODE_ID", InetAddress.getLocalHost().getHostName());
        long ttl = Long.parseLong(env("JWT_TTL_SECONDS", "900"));

        JwtService jwt = new JwtService(segredo, ttl);
        AuditLog auditoria = new AuditLog(arquivoAuditoria, noId);

        // TLS no canal; com MTLS=true o servidor tambem exige certificado de cliente (mTLS)
        TlsServerCredentials.Builder tls = TlsServerCredentials.newBuilder()
                .keyManager(new File(certDir, "server.crt"), new File(certDir, "server.key"));
        if (mtls) {
            tls.trustManager(new File(certDir, "ca.crt"))
               .clientAuth(TlsServerCredentials.ClientAuth.REQUIRE);
        }

        // ATENCAO: no gRPC-Java o ULTIMO interceptador adicionado e o PRIMEIRO a executar.
        // Ordem de execucao resultante: Auditoria -> Autenticacao (JWT) -> Autorizacao (RBAC) -> servico.
        Server servidor = Grpc.newServerBuilderForPort(porta, tls.build())
                .addService(new AuthServiceImpl(new UserStore(), jwt))
                .addService(new LabServiceImpl(Clock.systemUTC()))
                .addService(new AuditServiceImpl(auditoria))
                .intercept(new AuthorizationInterceptor())
                .intercept(new AuthenticationInterceptor(jwt))
                .intercept(new AuditInterceptor(auditoria))
                .build()
                .start();

        LOG.info("Servidor SA3 no ar na porta " + porta + " | mTLS=" + mtls + " | no=" + noId
                + " | auditoria=" + arquivoAuditoria);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            servidor.shutdown();
            try {
                servidor.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }));
        servidor.awaitTermination();
    }
}
