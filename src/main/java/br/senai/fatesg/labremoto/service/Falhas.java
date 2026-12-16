package br.senai.fatesg.labremoto.service;

import br.senai.fatesg.labremoto.security.SecurityContext;
import br.senai.fatesg.labremoto.security.SecurityContext.AuditHolder;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

/** Encerra a chamada com erro: mensagem curta ao cliente, motivo detalhado na auditoria. */
final class Falhas {
    private Falhas() {}

    static void negar(StreamObserver<?> saida, Status.Code codigo, String mensagemPublica, String motivoInterno) {
        AuditHolder holder = SecurityContext.AUDIT.get();
        if (holder != null) {
            holder.detalhe = motivoInterno;
        }
        saida.onError(codigo.toStatus().withDescription(mensagemPublica).asRuntimeException());
    }
}
