package br.senai.fatesg.labremoto.interceptor;

import br.senai.fatesg.labremoto.security.JwtService;
import br.senai.fatesg.labremoto.security.Papel;
import br.senai.fatesg.labremoto.security.Politicas;
import br.senai.fatesg.labremoto.security.SecurityContext;
import br.senai.fatesg.labremoto.security.SecurityContext.AuditHolder;
import io.grpc.Context;
import io.grpc.Contexts;
import io.grpc.Metadata;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.Status;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;

/** Autenticacao: exige "authorization: Bearer <jwt>" nos metadados de toda chamada nao publica. */
public final class AuthenticationInterceptor implements ServerInterceptor {
    private static final Metadata.Key<String> AUTORIZACAO =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);

    private final JwtService jwt;

    public AuthenticationInterceptor(JwtService jwt) {
        this.jwt = jwt;
    }

    @Override
    public <ReqT, RespT> ServerCall.Listener<ReqT> interceptCall(
            ServerCall<ReqT, RespT> call, Metadata headers, ServerCallHandler<ReqT, RespT> next) {

        String metodo = call.getMethodDescriptor().getFullMethodName();
        if (Politicas.PUBLICOS.contains(metodo)) {
            return next.startCall(call, headers);
        }

        AuditHolder holder = SecurityContext.AUDIT.get();
        String valor = headers.get(AUTORIZACAO);
        if (valor == null || !valor.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return negar(call, holder, "token ausente ou fora do formato Bearer");
        }
        try {
            Claims claims = jwt.validar(valor.substring(7).trim());
            String usuario = claims.getSubject();
            Papel papel = Papel.valueOf(claims.get("papel", String.class));
            if (holder != null) {
                holder.usuario = usuario;
                holder.papel = papel.name();
            }
            Context ctx = Context.current()
                    .withValue(SecurityContext.USUARIO, usuario)
                    .withValue(SecurityContext.PAPEL, papel);
            return Contexts.interceptCall(ctx, call, headers, next);
        } catch (JwtException | IllegalArgumentException | NullPointerException e) {
            return negar(call, holder, "token invalido: " + e.getClass().getSimpleName());
        }
    }

    private static <ReqT, RespT> ServerCall.Listener<ReqT> negar(
            ServerCall<ReqT, RespT> call, AuditHolder holder, String motivo) {
        if (holder != null) holder.detalhe = motivo; // motivo detalhado so na auditoria
        call.close(Status.UNAUTHENTICATED.withDescription("Nao autenticado"), new Metadata());
        return new ServerCall.Listener<ReqT>() {};
    }
}
