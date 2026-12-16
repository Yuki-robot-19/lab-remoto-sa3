package br.senai.fatesg.labremoto.security;

import io.grpc.Context;

/** Chaves do io.grpc.Context compartilhadas entre interceptadores e servicos. */
public final class SecurityContext {
    private SecurityContext() {}

    public static final Context.Key<AuditHolder> AUDIT = Context.key("audit-holder");
    public static final Context.Key<String> USUARIO = Context.key("usuario");
    public static final Context.Key<Papel> PAPEL = Context.key("papel");

    /**
     * Objeto mutavel criado pelo AuditInterceptor (o mais externo). Os demais interceptadores
     * e os servicos o preenchem (usuario, papel, recurso, motivo da negacao) e ele e lido
     * quando a chamada fecha, para gravar um unico registro de auditoria por chamada.
     */
    public static final class AuditHolder {
        public final String operacao;
        public final String ip;
        public volatile String usuario = "anonimo";
        public volatile String papel = "-";
        public volatile String recurso = "-";
        public volatile String detalhe = "";

        public AuditHolder(String operacao, String ip) {
            this.operacao = operacao;
            this.ip = ip;
        }
    }
}
