package denis.authenticationservice.service.impl;

import denis.authenticationservice.dto.TokenResponse;
import denis.authenticationservice.entity.Role;
import denis.authenticationservice.entity.User;
import denis.authenticationservice.exception.AuthValidationException;
import denis.authenticationservice.exception.UserAlreadyExistsException;
import denis.authenticationservice.repository.UserRepository;
import denis.authenticationservice.service.AuthService;
import io.jsonwebtoken.Claims;
import jakarta.transaction.Transactional;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import java.util.UUID;

@Service
public class AuthServiceImpl implements AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthServiceImpl(JwtService jwtService, UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public UUID registerUser(String login, String password) {
        if (userRepository.findByLogin(login).isPresent()) {
            throw new UserAlreadyExistsException(login);
        }
        User user = new User();
        user.setLogin(login);
        user.setPassword(passwordEncoder.encode(password));
        user.setRole(Role.USER);
        User savedUser = userRepository.save(user);
        return savedUser.getId();
    }

    @Override
    public TokenResponse login(String login, String rawPassword) {
        User user = userRepository.findByLogin(login)
                .orElseThrow(() -> new AuthValidationException("Login does not exist."));
        if (!passwordEncoder.matches(rawPassword, user.getPassword())) {
            throw new AuthValidationException("Invalid login or password.");
        }
        return new TokenResponse(
                jwtService.generateAccessToken(user),
                jwtService.generateRefreshToken(user)
        );
    }

    @Override
    public void validateToken(String authHeader) {
              if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new AuthValidationException("Missing or invalid Authorization header.");
        }
        String token = authHeader.substring(7);
        jwtService.validateToken(token);
    }

    @Override
    public TokenResponse refreshToken(String refreshToken) {
        if (refreshToken == null) {
            throw new AuthValidationException("Refresh token is required.");
        }
        jwtService.validateToken(refreshToken);
        Claims claims = jwtService.extractClaims(refreshToken);
        if (!"refresh".equals(claims.get("type"))) {
            throw new AuthValidationException("Invalid refresh token.");
        }
        UUID userId = UUID.fromString(claims.get("user_id").toString());
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AuthValidationException("User does not exist."));
        return new TokenResponse(
                jwtService.generateAccessToken(user),
                jwtService.generateRefreshToken(user)
        );
    }

    @Transactional
    public void rollbackRegistration(UUID userId) {
            userRepository.deleteById(userId);
    }
}
