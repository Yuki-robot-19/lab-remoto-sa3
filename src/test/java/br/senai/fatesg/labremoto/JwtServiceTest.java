package br.senai.fatesg.labremoto;

import br.senai.fatesg.labremoto.security.JwtService;
import br.senai.fatesg.labremoto.security.Papel;
import io.jsonwebtoken.JwtException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class JwtServiceTest {
    private static final String SEGREDO = "segredo-de-teste-com-mais-de-32-bytes!!";

    @Test
    void emiteEValidaToken() {
        JwtService jwt = new JwtService(SEGREDO, 60);
        var claims = jwt.validar(jwt.emitir("carla", Papel.DOCENTE).token());
        assertEquals("carla", claims.getSubject());
        assertEquals("DOCENTE", claims.get("papel", String.class));
    }

    @Test
    void rejeitaTokenAdulterado() {
        JwtService jwt = new JwtService(SEGREDO, 60);
        String token = jwt.emitir("ana", Papel.ESTUDANTE).token();
        String ruim = token.substring(0, token.length() - 2) + (token.endsWith("AA") ? "BB" : "AA");
        assertThrows(JwtException.class, () -> jwt.validar(ruim));
    }

    @Test
    void rejeitaTokenDeOutraChave() {
        String token = new JwtService(SEGREDO, 60).emitir("ana", Papel.ESTUDANTE).token();
        JwtService outro = new JwtService("outra-chave-totalmente-diferente-123456", 60);
        assertThrows(JwtException.class, () -> outro.validar(token));
    }

    @Test
    void rejeitaTokenExpirado() {
        JwtService jwt = new JwtService(SEGREDO, -10);
        String token = jwt.emitir("ana", Papel.ESTUDANTE).token();
        assertThrows(JwtException.class, () -> jwt.validar(token));
    }

    @Test
    void rejeitaSegredoCurto() {
        assertThrows(IllegalArgumentException.class, () -> new JwtService("curto", 60));
    }
}
