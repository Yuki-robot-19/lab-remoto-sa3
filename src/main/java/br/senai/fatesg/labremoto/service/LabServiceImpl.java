package br.senai.fatesg.labremoto.service;

import br.senai.fatesg.labremoto.grpc.CategoriaMaquina;
import br.senai.fatesg.labremoto.grpc.EstadoReserva;
import br.senai.fatesg.labremoto.grpc.LabServiceGrpc;
import br.senai.fatesg.labremoto.grpc.ListarMaquinasResponse;
import br.senai.fatesg.labremoto.grpc.ListarSessoesResponse;
import br.senai.fatesg.labremoto.grpc.Maquina;
import br.senai.fatesg.labremoto.grpc.Reserva;
import br.senai.fatesg.labremoto.grpc.ReservaRequest;
import br.senai.fatesg.labremoto.grpc.SessaoRequest;
import br.senai.fatesg.labremoto.grpc.Vazio;
import br.senai.fatesg.labremoto.security.Papel;
import br.senai.fatesg.labremoto.security.SecurityContext;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Regras de negocio do laboratorio remoto. A autenticacao e o RBAC ja foram aplicados pelos
 * interceptadores; aqui ficam as regras ABAC, que dependem de atributos do sujeito (papel, login),
 * do recurso (categoria da maquina, titular da reserva) e do ambiente (horario).
 */
public final class LabServiceImpl extends LabServiceGrpc.LabServiceImplBase {
    private static final long TOLERANCIA_S = 300;                 // 5 min
    private static final long ANTECEDENCIA_MAXIMA_S = 7L * 24 * 3600;
    private static final int DURACAO_MINIMA_MIN = 15;

    private static final class ReservaDados {
        final String id;
        final String maquinaId;
        final String usuario;
        final long inicio;
        final long fim;
        EstadoReserva estado = EstadoReserva.RESERVADA;

        ReservaDados(String id, String maquinaId, String usuario, long inicio, long fim) {
            this.id = id;
            this.maquinaId = maquinaId;
            this.usuario = usuario;
            this.inicio = inicio;
            this.fim = fim;
        }

        Reserva toProto() {
            return Reserva.newBuilder().setId(id).setMaquinaId(maquinaId).setUsuario(usuario)
                    .setInicioEpoch(inicio).setFimEpoch(fim).setEstado(estado).build();
        }
    }

    private final Clock relogio;
    private final Map<String, Maquina> catalogo = new LinkedHashMap<>();
    private final Map<String, ReservaDados> reservas = new LinkedHashMap<>();
    private int proximoId = 1;

    public LabServiceImpl(Clock relogio) {
        this.relogio = relogio;
        adicionar("VM-LINUX-01", "Linux Ubuntu 24.04", CategoriaMaquina.BASICO, "Programacao e sistemas operacionais");
        adicionar("VM-LINUX-02", "Linux Ubuntu 24.04", CategoriaMaquina.BASICO, "Programacao e sistemas operacionais");
        adicionar("VM-REDES-01", "Laboratorio de redes", CategoriaMaquina.BASICO, "Simulacao de redes e roteamento");
        adicionar("VM-GPU-01", "Estacao com GPU", CategoriaMaquina.AVANCADO, "Treinamento de modelos de aprendizado de maquina");
        adicionar("VM-GPU-02", "Estacao com GPU", CategoriaMaquina.AVANCADO, "Renderizacao e processamento paralelo");
    }

    private void adicionar(String id, String nome, CategoriaMaquina cat, String descricao) {
        catalogo.put(id, Maquina.newBuilder().setId(id).setNome(nome).setCategoria(cat).setDescricao(descricao).build());
    }

    @Override
    public void listarMaquinas(Vazio req, StreamObserver<ListarMaquinasResponse> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = "catalogo";
        saida.onNext(ListarMaquinasResponse.newBuilder().addAllMaquinas(catalogo.values()).build());
        saida.onCompleted();
    }

    @Override
    public void reservarMaquina(ReservaRequest req, StreamObserver<Reserva> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = req.getMaquinaId();
        String usuario = SecurityContext.USUARIO.get();
        Papel papel = SecurityContext.PAPEL.get();

        Maquina maquina = catalogo.get(req.getMaquinaId());
        if (maquina == null) {
            Falhas.negar(saida, Status.Code.NOT_FOUND, "Maquina inexistente", "maquina nao encontrada");
            return;
        }
        // ABAC 1: atributo do recurso (categoria) x atributo do sujeito (papel)
        if (maquina.getCategoria() == CategoriaMaquina.AVANCADO && !papel.podeUsarCategoriaAvancada()) {
            Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Maquina restrita a monitores e docentes",
                    "ABAC: categoria AVANCADO nao permitida ao papel " + papel);
            return;
        }
        // ABAC 2: duracao maxima conforme o papel
        int duracao = req.getDuracaoMinutos();
        int maxima = papel.duracaoMaximaMinutos();
        if (duracao < DURACAO_MINIMA_MIN || duracao > maxima) {
            Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Duracao fora do limite do seu perfil",
                    "ABAC: duracao " + duracao + " min fora de [" + DURACAO_MINIMA_MIN + ", " + maxima + "] para " + papel);
            return;
        }
        // ABAC 3: atributo de ambiente (tempo) - janela de agendamento
        long agora = relogio.instant().getEpochSecond();
        long inicio = req.getInicioEpoch() == 0 ? agora : req.getInicioEpoch();
        if (inicio < agora - TOLERANCIA_S || inicio > agora + ANTECEDENCIA_MAXIMA_S) {
            Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Horario fora da janela de agendamento",
                    "ABAC: inicio fora da janela (passado alem de 5 min ou mais de 7 dias a frente)");
            return;
        }
        long fim = inicio + duracao * 60L;

        ReservaDados criada;
        synchronized (this) {
            for (ReservaDados r : reservas.values()) {
                boolean ativa = r.estado == EstadoReserva.RESERVADA || r.estado == EstadoReserva.EM_USO;
                if (ativa && r.maquinaId.equals(maquina.getId()) && inicio < r.fim && fim > r.inicio) {
                    Falhas.negar(saida, Status.Code.ALREADY_EXISTS, "Maquina ja reservada nesse horario",
                            "conflito com a reserva " + r.id);
                    return;
                }
            }
            criada = new ReservaDados("R-" + proximoId++, maquina.getId(), usuario, inicio, fim);
            reservas.put(criada.id, criada);
        }
        if (holder != null) holder.recurso = maquina.getId() + "/" + criada.id;
        saida.onNext(criada.toProto());
        saida.onCompleted();
    }

    @Override
    public void iniciarSessao(SessaoRequest req, StreamObserver<Reserva> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = req.getReservaId();
        String usuario = SecurityContext.USUARIO.get();

        synchronized (this) {
            ReservaDados r = reservas.get(req.getReservaId());
            if (r == null) {
                Falhas.negar(saida, Status.Code.NOT_FOUND, "Reserva inexistente", "reserva nao encontrada");
                return;
            }
            // ABAC: somente o titular da reserva inicia a sessao
            if (!r.usuario.equals(usuario)) {
                Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Voce nao e o titular desta reserva",
                        "ABAC: " + usuario + " tentou iniciar reserva de " + r.usuario);
                return;
            }
            if (r.estado != EstadoReserva.RESERVADA) {
                Falhas.negar(saida, Status.Code.FAILED_PRECONDITION, "Reserva nao esta no estado RESERVADA",
                        "estado atual: " + r.estado);
                return;
            }
            // ABAC: atributo de ambiente - so dentro da janela agendada
            long agora = relogio.instant().getEpochSecond();
            if (agora < r.inicio - TOLERANCIA_S || agora > r.fim) {
                Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Fora da janela agendada",
                        "ABAC: agora=" + agora + " fora de [" + r.inicio + ", " + r.fim + "]");
                return;
            }
            r.estado = EstadoReserva.EM_USO;
            saida.onNext(r.toProto());
            saida.onCompleted();
        }
    }

    @Override
    public void encerrarSessao(SessaoRequest req, StreamObserver<Reserva> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = req.getReservaId();
        String usuario = SecurityContext.USUARIO.get();
        Papel papel = SecurityContext.PAPEL.get();

        synchronized (this) {
            ReservaDados r = reservas.get(req.getReservaId());
            if (r == null) {
                Falhas.negar(saida, Status.Code.NOT_FOUND, "Reserva inexistente", "reserva nao encontrada");
                return;
            }
            // ABAC: titular OU papel de supervisao
            if (!r.usuario.equals(usuario) && !papel.supervisiona()) {
                Falhas.negar(saida, Status.Code.PERMISSION_DENIED, "Apenas o titular ou a supervisao encerram a sessao",
                        "ABAC: " + usuario + " (" + papel + ") tentou encerrar sessao de " + r.usuario);
                return;
            }
            if (r.estado != EstadoReserva.EM_USO) {
                Falhas.negar(saida, Status.Code.FAILED_PRECONDITION, "Sessao nao esta em uso",
                        "estado atual: " + r.estado);
                return;
            }
            r.estado = EstadoReserva.ENCERRADA;
            saida.onNext(r.toProto());
            saida.onCompleted();
        }
    }

    @Override
    public void listarSessoesAtivas(Vazio req, StreamObserver<ListarSessoesResponse> saida) {
        var holder = SecurityContext.AUDIT.get();
        if (holder != null) holder.recurso = "sessoes-ativas";
        ListarSessoesResponse.Builder b = ListarSessoesResponse.newBuilder();
        synchronized (this) {
            for (ReservaDados r : reservas.values()) {
                if (r.estado == EstadoReserva.EM_USO) b.addSessoes(r.toProto());
            }
        }
        saida.onNext(b.build());
        saida.onCompleted();
    }
}
