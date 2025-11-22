package denis.authenticationservice.service;

import denis.authenticationservice.dto.TokenResponse;


public interface AuthService {

    TokenResponse login(String login, String rawPassword);
    void registerUser(String login, String password);
    void validateToken(String token);
    TokenResponse refreshToken(String refreshToken);

}
