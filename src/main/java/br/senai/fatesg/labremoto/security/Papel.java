package br.senai.fatesg.labremoto.security;

/** Papeis academicos (RBAC) e atributos derivados do papel usados pelas regras ABAC. */
public enum Papel {
    ESTUDANTE, MONITOR, DOCENTE;

    /** Duracao maxima de uma reserva, em minutos. */
    public int duracaoMaximaMinutos() {
        return switch (this) {
            case ESTUDANTE -> 120;
            case MONITOR -> 240;
            case DOCENTE -> 480;
        };
    }

    /** Maquinas da categoria AVANCADO (GPU) exigem papel de supervisao. */
    public boolean podeUsarCategoriaAvancada() {
        return this != ESTUDANTE;
    }

    /** Monitores e docentes podem encerrar sessoes de outros usuarios. */
    public boolean supervisiona() {
        return this != ESTUDANTE;
    }
}
