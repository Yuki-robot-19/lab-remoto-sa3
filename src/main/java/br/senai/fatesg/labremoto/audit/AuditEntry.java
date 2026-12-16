package br.senai.fatesg.labremoto.audit;

/** Um registro da trilha de auditoria (uma linha JSON no arquivo). */
public class AuditEntry {
    public long seq;               // relogio logico (monotonico, persistido)
    public String timestampUtc;    // relogio fisico (UTC)
    public String usuario;
    public String papel;
    public String operacao;        // ex.: labremoto.v1.LabService/ReservarMaquina
    public String recurso;
    public String resultado;       // SUCESSO | NEGADO | FALHA
    public String statusGrpc;
    public String detalhe;
    public String ipOrigem;
    public String no;              // identificador do no que registrou
    public String hashAnterior;
    public String hash;
}
