package denis.authenticationservice.service;

import denis.authenticationservice.dto.TokenResponse;

import java.util.UUID;


public interface AuthService {

    TokenResponse login(String login, String rawPassword);
    UUID registerUser(String login, String password);
    void validateToken(String token);
    TokenResponse refreshToken(String refreshToken);
    void rollbackRegistration(UUID userId);

}
