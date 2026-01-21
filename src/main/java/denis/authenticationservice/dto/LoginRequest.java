package denis.authenticationservice.dto;

public record LoginRequest(
        String login,
        String password
) {}
