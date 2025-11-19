package denis.authenticationservice.dto;

public record RegisterRequest(
        String login,
        String password
) {}