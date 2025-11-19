package denis.authenticationservice.dto;

public record TokenResponse(
        String accessToken,
        String refreshToken
) {}
