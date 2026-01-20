package denis.authenticationservice.dto;

import jakarta.validation.constraints.NotBlank;

public record RefreshTokenDto(
        @NotBlank(message = "Токен не может быть пустым.")
        String refreshToken
) {
}
