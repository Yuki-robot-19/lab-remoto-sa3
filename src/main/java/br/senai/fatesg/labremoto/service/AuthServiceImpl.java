package br.senai.fatesg.labremoto.service;

import br.senai.fatesg.labremoto.grpc.AuthServiceGrpc;
import br.senai.fatesg.labremoto.grpc.LoginRequest;
import br.senai.fatesg.labremoto.grpc.LoginResponse;
import br.senai.fatesg.labremoto.security.JwtService;
import br.senai.fatesg.labremoto.security.SecurityContext;
import br.senai.fatesg.labremoto.security.SecurityContext.AuditHolder;
import br.senai.fatesg.labremoto.security.UserStore;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

public final class AuthServiceImpl extends AuthServiceGrpc.AuthServiceImplBase {
    private final UserStore usuarios;
    private final JwtService jwt;

    public AuthServiceImpl(UserStore usuarios, JwtService jwt) {
        this.usuarios = usuarios;
        this.jwt = jwt;
    }

    @Override
    public void login(LoginRequest req, StreamObserver<LoginResponse> saida) {
        AuditHolder holder = SecurityContext.AUDIT.get();
        if (holder != null) {
            holder.usuario = req.getUsuario().isBlank() ? "anonimo" : req.getUsuario();
            holder.recurso = "credenciais";
        }
        var encontrado = usuarios.autenticar(req.getUsuario(), req.getSenha());
        if (encontrado.isEmpty()) {
            Falhas.negar(saida, Status.Code.UNAUTHENTICATED, "Credenciais invalidas",
                    "login recusado para o usuario informado");
            return;
        }
        var u = encontrado.get();
        if (holder != null) {
            holder.papel = u.papel().name();
        }
        var emitido = jwt.emitir(u.login(), u.papel());
        saida.onNext(LoginResponse.newBuilder()
                .setToken(emitido.token())
                .setPapel(u.papel().name())
                .setExpiraEmEpoch(emitido.expiraEmEpoch())
                .build());
        saida.onCompleted();
    }
}
