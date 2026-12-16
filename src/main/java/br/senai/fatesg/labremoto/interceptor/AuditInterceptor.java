package br.senai.fatesg.labremoto.interceptor;

import br.senai.fatesg.labremoto.audit.AuditLog;
import br.senai.fatesg.labremoto.security.SecurityContext;
import br.senai.fatesg.labremoto.security.SecurityContext.AuditHolder;
import io.grpc.Contexts;
import io.grpc.Context;
import io.grpc.ForwardingServerCall;
import io.grpc.Grpc;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.net.SocketAddress;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Interceptador mais externo: cria o AuditHolder da chamada e, quando a chamada fecha
 * (sucesso, negacao ou falha), grava exatamente um registro na trilha de auditoria.
 */
public final class AuditInterceptor implements ServerInterceptor {
    private static final Logger LOG = Logger.getLogger(AuditInterceptor.class.getName());
    private final AuditLog auditLog;

    public AuditInterceptor(AuditLog auditLog) {
        this.auditLog = auditLog;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {

        String operacao = call.getMethodDescriptor().getFullMethodName();
        SocketAddress remoto = call.getAttributes().get(Grpc.TRANSPORT_ATTR_REMOTE_ADDR);
        String ip = remoto == null ? "desconhecido" : remoto.toString().replaceFirst("^/", "");
        AuditHolder holder = new AuditHolder(operacao, ip);

        ServerCall<ReqT, RespT> observada = new ForwardingServerCall.SimpleForwardingServerCall<ReqT, RespT>(call) {
            @Override
            public void close(Status status, Metadata trailers) {
                try {
                    String detalhe = holder.detalhe.isEmpty()
                            ? (status.getDescription() == null ? "" : status.getDescription())
                            : holder.detalhe;
                    auditLog.registrar(holder.usuario, holder.papel, holder.operacao, holder.recurso,
                            classificar(status), status.getCode().name(), detalhe, holder.ip);
                } catch (RuntimeException e) {
                    LOG.log(Level.SEVERE, "Falha ao registrar auditoria", e);
                }
                super.close(status, trailers);
            }
        };

        Context ctx = Context.current().withValue(SecurityContext.AUDIT, holder);
        return Contexts.interceptCall(ctx, observada, headers, next);
    }

    private static String classificar(Status status) {
        if (status.isOk()) return "SUCESSO";
        return switch (status.getCode()) {
            case UNAUTHENTICATED, PERMISSION_DENIED -> "NEGADO";
            default -> "FALHA";
        };
    }
}
