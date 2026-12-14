package vn.edu.jwt.user;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.List;

@RestController
@RequestMapping("/users")
public class UserController {

    private final AppUserRepository users;

    public UserController(AppUserRepository users) {
        this.users = users;
    }

    @GetMapping("/me")
    public UserResponse currentUser(@AuthenticationPrincipal Jwt jwt) {
        AppUser user = users.findByUsername(jwt.getSubject()).orElseThrow();
        return UserResponse.from(user);
    }

    @GetMapping
    public List<UserResponse> allUsers() {
        return users.findAll().stream().map(UserResponse::from).toList();
    }

    public record UserResponse(Long id, String username, String email, String role, Instant createdAt) {

        static UserResponse from(AppUser user) {
            return new UserResponse(
                    user.getId(),
                    user.getUsername(),
                    user.getEmail(),
                    user.getRole(),
                    user.getCreatedAt());
        }
    }
}
