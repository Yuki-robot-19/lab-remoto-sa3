package br.senai.fatesg.labremoto.service;

import br.senai.fatesg.labremoto.audit.AuditEntry;
import br.senai.fatesg.labremoto.audit.AuditLog;
import br.senai.fatesg.labremoto.grpc.AuditServiceGrpc;
import br.senai.fatesg.labremoto.grpc.FiltroAuditoria;
import br.senai.fatesg.labremoto.grpc.IntegridadeResponse;
import br.senai.fatesg.labremoto.grpc.RegistroAuditoria;
import br.senai.fatesg.labremoto.grpc.Vazio;
import br.senai.fatesg.labremoto.security.SecurityContext;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

import java.io.IOException;
import java.util.List;

public final class AuditServiceImpl extends AuditServiceGrpc.AuditServiceImplBase {
    private final AuditLog log;

    public AuditServiceImpl(AuditLog log) {
        this.log = log;
    }

    @Override
    public void consultar(FiltroAuditoria filtro, StreamObserver<RegistroAuditoria> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = "trilha-de-auditoria";
        try {
            int limite = filtro.getLimite() == 0 ? 50 : filtro.getLimite();
            List<AuditEntry> registros = log.listar(filtro.getUsuario(), filtro.getResultado(), limite);
            for (AuditEntry e : registros) {
                saida.onNext(RegistroAuditoria.newBuilder()
                        .setSeq(e.seq)
                        .setTimestampUtc(nv(e.timestampUtc))
                        .setUsuario(nv(e.usuario))
                        .setPapel(nv(e.papel))
                        .setOperacao(nv(e.operacao))
                        .setRecurso(nv(e.recurso))
                        .setResultado(nv(e.resultado))
                        .setStatusGrpc(nv(e.statusGrpc))
                        .setDetalhe(nv(e.detalhe))
                        .setIpOrigem(nv(e.ipOrigem))
                        .setNo(nv(e.no))
                        .setHashAnterior(nv(e.hashAnterior))
                        .setHash(nv(e.hash))
                        .build());
            }
            saida.onCompleted();
        } catch (IOException e) {
            Falhas.negar(saida, Status.Code.INTERNAL, "Erro ao ler a auditoria", "IOException: " + e.getMessage());
        }
    }

    @Override
    public void verificarIntegridade(Vazio req, StreamObserver<IntegridadeResponse> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = "trilha-de-auditoria";
        try {
            AuditLog.Verificacao v = log.verificar();
            saida.onNext(IntegridadeResponse.newBuilder()
                    .setIntegra(v.integra())
                    .setRegistros(v.registros())
                    .setPrimeiroInvalido(v.primeiroInvalido())
                    .build());
            saida.onCompleted();
        } catch (IOException e) {
            Falhas.negar(saida, Status.Code.INTERNAL, "Erro ao verificar a auditoria", "IOException: " + e.getMessage());
        }
    }

    private static String nv(String s) {
        return s == null ? "" : s;
    }
}
