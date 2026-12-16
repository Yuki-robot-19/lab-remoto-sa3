package br.senai.fatesg.labremoto;

import br.senai.fatesg.labremoto.audit.AuditLog;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditLogTest {

    private static void tresRegistros(AuditLog log) {
        log.registrar("ana", "ESTUDANTE", "labremoto.v1.LabService/ListarMaquinas", "catalogo", "SUCESSO", "OK", "", "10.0.0.2:1");
        log.registrar("ana", "ESTUDANTE", "labremoto.v1.AuditService/Consultar", "trilha", "NEGADO", "PERMISSION_DENIED", "RBAC", "10.0.0.2:1");
        log.registrar("carla", "DOCENTE", "labremoto.v1.AuditService/Consultar", "trilha", "SUCESSO", "OK", "", "10.0.0.3:2");
    }

    @Test
    void cadeiaIntegraAposRegistros(@TempDir Path dir) throws Exception {
        AuditLog log = new AuditLog(dir.resolve("a.jsonl"), "no-1");
        tresRegistros(log);
        var v = log.verificar();
        assertTrue(v.integra());
        assertEquals(3, v.registros());
    }

    @Test
    void adulteracaoEDetectada(@TempDir Path dir) throws Exception {
        Path arquivo = dir.resolve("a.jsonl");
        AuditLog log = new AuditLog(arquivo, "no-1");
        tresRegistros(log);

        List<String> linhas = Files.readAllLines(arquivo, StandardCharsets.UTF_8);
        linhas.set(1, linhas.get(1).replace("NEGADO", "SUCESSO")); // esconde uma negacao
        Files.write(arquivo, linhas, StandardCharsets.UTF_8);

        var v = log.verificar();
        assertFalse(v.integra());
        assertEquals(2, v.primeiroInvalido());
    }

    @Test
    void reaberturaContinuaACadeia(@TempDir Path dir) throws Exception {
        Path arquivo = dir.resolve("a.jsonl");
        tresRegistros(new AuditLog(arquivo, "no-1"));
        AuditLog reaberto = new AuditLog(arquivo, "no-1");
        var e = reaberto.registrar("bruno", "MONITOR", "x", "y", "SUCESSO", "OK", "", "ip");
        assertEquals(4, e.seq);
        assertTrue(reaberto.verificar().integra());
    }
}
