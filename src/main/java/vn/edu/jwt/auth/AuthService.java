package vn.edu.jwt.auth;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import vn.edu.jwt.auth.AuthExceptions.InvalidCredentials;
import vn.edu.jwt.auth.AuthExceptions.UsernameAlreadyExists;
import vn.edu.jwt.token.TokenService;
import vn.edu.jwt.user.AppUser;
import vn.edu.jwt.user.AppUserRepository;

@Service
public class AuthService {

    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final TokenService tokens;

    public AuthService(AppUserRepository users, PasswordEncoder passwordEncoder, TokenService tokens) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.tokens = tokens;
    }

    @Transactional
    public TokenResponse register(AuthRequests.Register request) {
        if (users.existsByUsernameOrEmail(request.username(), request.email())) {
            throw new UsernameAlreadyExists();
        }
        AppUser user = users.save(new AppUser(
                request.username(),
                request.email(),
                passwordEncoder.encode(request.password())));
        return tokens.createSession(user);
    }

    @Transactional
    public TokenResponse login(AuthRequests.Login request) {
        AppUser user = users.findByUsername(request.username())
                .filter(account -> passwordEncoder.matches(request.password(), account.getPasswordHash()))
                .orElseThrow(InvalidCredentials::new);
        return tokens.createSession(user);
    }

    public TokenResponse refresh(String refreshToken) {
        return tokens.rotateRefreshToken(refreshToken);
    }

    public void logout(String sessionId) {
        tokens.revokeSession(sessionId);
    }
}
