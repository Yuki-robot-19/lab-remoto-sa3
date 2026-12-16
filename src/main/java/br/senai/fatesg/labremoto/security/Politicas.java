package br.senai.fatesg.labremoto.security;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/** Politicas estaticas: metodos publicos e matriz RBAC (metodo gRPC -> papeis permitidos). */
public final class Politicas {
    private Politicas() {}

    public static final Set<String> PUBLICOS = Set.of("labremoto.v1.AuthService/Login");

    /** Qualquer metodo fora desta matriz e negado (default deny). */
    public static final Map<String, Set<Papel>> RBAC = Map.of(
            "labremoto.v1.LabService/ListarMaquinas", EnumSet.allOf(Papel.class),
            "labremoto.v1.LabService/ReservarMaquina", EnumSet.allOf(Papel.class),
            "labremoto.v1.LabService/IniciarSessao", EnumSet.allOf(Papel.class),
            "labremoto.v1.LabService/EncerrarSessao", EnumSet.allOf(Papel.class),
            "labremoto.v1.LabService/ListarSessoesAtivas", EnumSet.of(Papel.MONITOR, Papel.DOCENTE),
            "labremoto.v1.AuditService/Consultar", EnumSet.of(Papel.DOCENTE),
            "labremoto.v1.AuditService/VerificarIntegridade", EnumSet.of(Papel.DOCENTE));
}
