package br.senai.fatesg.labremoto.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;

/** Emissao e validacao de tokens JWT assinados com HMAC-SHA256 (HS256). */
public final class JwtService {
    public static final String ISSUER = "labremoto-auth";

    public record TokenEmitido(String token, long expiraEmEpoch) {}

    private final SecretKey chave;
    private final long ttlSegundos;

    public JwtService(String segredo, long ttlSegundos) {
        byte[] bytes = segredo.getBytes(StandardCharsets.UTF_8);
        if (bytes.length < 32) {
            throw new IllegalArgumentException("JWT_SECRET precisa ter pelo menos 32 bytes (256 bits)");
        }
        this.chave = Keys.hmacShaKeyFor(bytes);
        this.ttlSegundos = ttlSegundos;
    }

    public TokenEmitido emitir(String usuario, Papel papel) {
        Instant agora = Instant.now();
        Instant expira = agora.plusSeconds(ttlSegundos);
        String token = Jwts.builder()
                .issuer(ISSUER)
                .subject(usuario)
                .claim("papel", papel.name())
                .id(UUID.randomUUID().toString())
                .issuedAt(Date.from(agora))
                .expiration(Date.from(expira))
                .signWith(chave)
                .compact();
        return new TokenEmitido(token, expira.getEpochSecond());
    }

    /**
     * Valida assinatura, emissor e expiracao.
     * @throws io.jsonwebtoken.JwtException se o token for invalido, adulterado ou expirado
     */
    public Claims validar(String token) {
        return Jwts.parser()
                .verifyWith(chave)
                .requireIssuer(ISSUER)
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }
}
