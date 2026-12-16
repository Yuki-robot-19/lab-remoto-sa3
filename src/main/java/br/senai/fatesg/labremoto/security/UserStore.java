package br.senai.fatesg.labremoto.security;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Repositorio de usuarios em memoria. Senhas guardadas como PBKDF2-HMAC-SHA256 com sal
 * individual. Os usuarios abaixo existem apenas para demonstracao academica.
 */
public final class UserStore {
    private static final int ITERACOES = 120_000;
    private static final int BITS = 256;

    public record Usuario(String login, Papel papel, byte[] sal, byte[] hash) {}

    private final Map<String, Usuario> usuarios = new HashMap<>();
    private final SecureRandom random = new SecureRandom();

    public UserStore() {
        adicionar("ana", Papel.ESTUDANTE, "estudante123");
        adicionar("diego", Papel.ESTUDANTE, "estudante456");
        adicionar("bruno", Papel.MONITOR, "monitor123");
        adicionar("carla", Papel.DOCENTE, "docente123");
    }

    private void adicionar(String login, Papel papel, String senha) {
        byte[] sal = new byte[16];
        random.nextBytes(sal);
        usuarios.put(login, new Usuario(login, papel, sal, derivar(senha.toCharArray(), sal)));
    }

    public Optional<Usuario> autenticar(String login, String senha) {
        Usuario u = usuarios.get(login);
        byte[] salConsulta = u != null ? u.sal() : new byte[16];
        byte[] calculado = derivar(senha.toCharArray(), salConsulta); // custo igual p/ usuario inexistente
        if (u != null && MessageDigest.isEqual(calculado, u.hash())) {
            return Optional.of(u);
        }
        return Optional.empty();
    }

    private static byte[] derivar(char[] senha, byte[] sal) {
        try {
            SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return f.generateSecret(new PBEKeySpec(senha, sal, ITERACOES, BITS)).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
