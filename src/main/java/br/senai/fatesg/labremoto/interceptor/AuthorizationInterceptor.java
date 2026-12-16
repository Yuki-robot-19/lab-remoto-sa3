package br.senai.fatesg.labremoto.interceptor;

import br.senai.fatesg.labremoto.security.Papel;
import br.senai.fatesg.labremoto.security.Politicas;
import br.senai.fatesg.labremoto.security.SecurityContext;
import br.senai.fatesg.labremoto.security.SecurityContext.AuditHolder;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;

import java.util.Set;

/** Autorizacao RBAC: confere o papel (ja autenticado) contra a matriz de politicas, com default deny. */
public final class AuthorizationInterceptor implements ServerInterceptor {

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {

        String metodo = call.getMethodDescriptor().getFullMethodName();
        if (Politicas.PUBLICOS.contains(metodo)) {
            return next.startCall(call, headers);
        }

        Papel papel = SecurityContext.PAPEL.get();
        Set<Papel> permitidos = Politicas.RBAC.get(metodo);
        if (papel == null || permitidos == null || !permitidos.contains(papel)) {
            AuditHolder holder = SecurityContext.AUDIT.get();
            if (holder != null) {
                holder.detalhe = "RBAC: papel " + papel + " sem permissao para " + metodo;
            }
            call.close(Status.PERMISSION_DENIED.withDescription("Acesso negado para o seu papel"), new Metadata());
            return new ServerCall.Listener<ReqT>() {};
        }
        return next.startCall(call, headers);
    }
}
