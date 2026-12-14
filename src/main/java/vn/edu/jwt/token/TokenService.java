package vn.edu.jwt.token;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.edu.jwt.auth.AuthExceptions.InvalidRefreshToken;
import vn.edu.jwt.auth.TokenResponse;
import vn.edu.jwt.user.AppUser;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

@Service
public class TokenService {

    private final RefreshSessionRepository sessions;
    private final JwtEncoder jwtEncoder;
    private final String issuer;
    private final long accessTokenMinutes;
    private final long refreshTokenDays;
    private final SecureRandom secureRandom = new SecureRandom();

    public TokenService(
            RefreshSessionRepository sessions,
            JwtEncoder jwtEncoder,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.access-token-minutes}") long accessTokenMinutes,
            @Value("${app.jwt.refresh-token-days}") long refreshTokenDays) {
        this.sessions = sessions;
        this.jwtEncoder = jwtEncoder;
        this.issuer = issuer;
        this.accessTokenMinutes = accessTokenMinutes;
        this.refreshTokenDays = refreshTokenDays;
    }

    @Transactional
    public TokenResponse createSession(AppUser user) {
        String sessionId = UUID.randomUUID().toString();
        Instant refreshExpiresAt = Instant.now().plus(refreshTokenDays, ChronoUnit.DAYS);
        String refreshToken = createRefreshToken(sessionId);
        sessions.save(new RefreshSession(sessionId, user, hash(refreshToken), refreshExpiresAt));
        return createTokenResponse(user, sessionId, refreshToken);
    }

    @Transactional(noRollbackFor = InvalidRefreshToken.class)
    public TokenResponse rotateRefreshToken(String refreshToken) {
        String[] parts = refreshToken.split("\\.", 2);
        if (parts.length != 2) {
            throw new InvalidRefreshToken();
        }

        RefreshSession session = sessions.findByIdForUpdate(parts[0])
                .orElseThrow(InvalidRefreshToken::new);

        if (session.getRevokedAt() != null || !session.getExpiresAt().isAfter(Instant.now())) {
            session.revoke();
            throw new InvalidRefreshToken();
        }

        if (!MessageDigest.isEqual(
                session.getRefreshTokenHash().getBytes(StandardCharsets.US_ASCII),
                hash(refreshToken).getBytes(StandardCharsets.US_ASCII))) {
            session.revoke();
            throw new InvalidRefreshToken();
        }

        String nextRefreshToken = createRefreshToken(session.getId());
        Instant expiresAt = Instant.now().plus(refreshTokenDays, ChronoUnit.DAYS);
        session.rotate(hash(nextRefreshToken), expiresAt);
        return createTokenResponse(session.getUser(), session.getId(), nextRefreshToken);
    }

    @Transactional
    public void revokeSession(String sessionId) {
        sessions.findByIdForUpdate(sessionId).ifPresent(RefreshSession::revoke);
    }

    @Transactional(readOnly = true)
    public boolean isSessionActive(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return false;
        }
        return sessions.findById(sessionId)
                .filter(session -> session.getRevokedAt() == null)
                .filter(session -> session.getExpiresAt().isAfter(Instant.now()))
                .isPresent();
    }

    private TokenResponse createTokenResponse(AppUser user, String sessionId, String refreshToken) {
        Instant issuedAt = Instant.now();
        Instant expiresAt = issuedAt.plus(accessTokenMinutes, ChronoUnit.MINUTES);
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(user.getUsername())
                .issuedAt(issuedAt)
                .expiresAt(expiresAt)
                .id(UUID.randomUUID().toString())
                .claim("sid", sessionId)
                .claim("roles", new String[]{user.getRole()})
                .build();
        String accessToken = jwtEncoder.encode(
                JwtEncoderParameters.from(
                        org.springframework.security.oauth2.jwt.JwsHeader.with(MacAlgorithm.HS256).build(),
                        claims))
                .getTokenValue();
        return new TokenResponse(accessToken, refreshToken, "Bearer",
                ChronoUnit.SECONDS.between(issuedAt, expiresAt));
    }

    private String createRefreshToken(String sessionId) {
        byte[] secret = new byte[32];
        secureRandom.nextBytes(secret);
        return sessionId + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
    }

    private String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
