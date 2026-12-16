package br.senai.fatesg.labremoto.audit;

import com.google.gson.Gson;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Trilha de auditoria append-only com encadeamento de hashes (SHA-256).
 * Cada registro inclui o hash do anterior; alterar ou remover um registro do meio
 * quebra a cadeia e e detectado por {@link #verificar()}.
 */
public final class AuditLog {
    public static final String GENESIS = "0".repeat(64);

    public record Verificacao(boolean integra, long registros, long primeiroInvalido) {}

    private final Path arquivo;
    private final String noId;
    private final Gson gson = new Gson();
    private long ultimoSeq = 0;
    private String ultimoHash = GENESIS;

    public AuditLog(Path arquivo, String noId) throws IOException {
        this.arquivo = arquivo;
        this.noId = noId;
        Path dir = arquivo.toAbsolutePath().getParent();
        if (dir != null) {
            Files.createDirectories(dir);
        }
        if (Files.exists(arquivo)) {
            for (String linha : Files.readAllLines(arquivo, StandardCharsets.UTF_8)) {
                if (linha.isBlank()) continue;
                AuditEntry e = gson.fromJson(linha, AuditEntry.class);
                ultimoSeq = e.seq;
                ultimoHash = e.hash;
            }
        }
    }

    public synchronized AuditEntry registrar(String usuario, String papel, String operacao, String recurso,
                                             String resultado, String statusGrpc, String detalhe, String ip) {
        AuditEntry e = new AuditEntry();
        e.seq = ultimoSeq + 1;
        e.timestampUtc = Instant.now().toString();
        e.usuario = usuario;
        e.papel = papel;
        e.operacao = operacao;
        e.recurso = recurso;
        e.resultado = resultado;
        e.statusGrpc = statusGrpc;
        e.detalhe = detalhe;
        e.ipOrigem = ip;
        e.no = noId;
        e.hashAnterior = ultimoHash;
        e.hash = calcularHash(e);
        try {
            Files.writeString(arquivo, gson.toJson(e) + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.SYNC);
        } catch (IOException ex) {
            throw new IllegalStateException("Falha ao gravar a trilha de auditoria", ex);
        }
        ultimoSeq = e.seq;
        ultimoHash = e.hash;
        return e;
    }

    public synchronized List<AuditEntry> listar(String usuario, String resultado, int limite) throws IOException {
        List<AuditEntry> saida = new ArrayList<>();
        if (!Files.exists(arquivo)) return saida;
        for (String linha : Files.readAllLines(arquivo, StandardCharsets.UTF_8)) {
            if (linha.isBlank()) continue;
            AuditEntry e = gson.fromJson(linha, AuditEntry.class);
            if (!usuario.isBlank() && !usuario.equals(e.usuario)) continue;
            if (!resultado.isBlank() && !resultado.equalsIgnoreCase(e.resultado)) continue;
            saida.add(e);
        }
        int n = saida.size();
        return (limite > 0 && n > limite) ? new ArrayList<>(saida.subList(n - limite, n)) : saida;
    }

    /** Recalcula a cadeia inteira e informa o primeiro registro invalido (1-based), se houver. */
    public synchronized Verificacao verificar() throws IOException {
        if (!Files.exists(arquivo)) return new Verificacao(true, 0, 0);
        String anterior = GENESIS;
        long n = 0;
        for (String linha : Files.readAllLines(arquivo, StandardCharsets.UTF_8)) {
            if (linha.isBlank()) continue;
            n++;
            AuditEntry e;
            try {
                e = gson.fromJson(linha, AuditEntry.class);
            } catch (RuntimeException ex) {
                return new Verificacao(false, n, n);
            }
            if (e == null || e.seq != n || !anterior.equals(e.hashAnterior) || !calcularHash(e).equals(e.hash)) {
                return new Verificacao(false, n, n);
            }
            anterior = e.hash;
        }
        return new Verificacao(true, n, 0);
    }

    private static String calcularHash(AuditEntry e) {
        String base = String.join("|", String.valueOf(e.seq), s(e.timestampUtc), s(e.usuario), s(e.papel),
                s(e.operacao), s(e.recurso), s(e.resultado), s(e.statusGrpc), s(e.detalhe), s(e.ipOrigem),
                s(e.no), s(e.hashAnterior));
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(base.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private static String s(String v) {
        return v == null ? "" : v;
    }
}
