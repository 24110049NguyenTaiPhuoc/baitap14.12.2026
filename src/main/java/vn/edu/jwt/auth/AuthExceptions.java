package vn.edu.jwt.auth;

public final class AuthExceptions {

    private AuthExceptions() {
    }

    public static class InvalidCredentials extends RuntimeException {
    }

    public static class InvalidRefreshToken extends RuntimeException {
    }

    public static class UsernameAlreadyExists extends RuntimeException {
    }
}
