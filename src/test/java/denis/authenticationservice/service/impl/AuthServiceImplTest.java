package denis.authenticationservice.service.impl;

import denis.authenticationservice.dto.TokenResponse;
import denis.authenticationservice.entity.Role;
import denis.authenticationservice.entity.User;
import denis.authenticationservice.exception.AuthValidationException;
import denis.authenticationservice.exception.UserAlreadyExistsException;
import denis.authenticationservice.repository.UserRepository;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceImplTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthServiceImpl authService;

    private User testUser;
    private final String login = "testUser";
    private final String password = "password123";

    @BeforeEach
    void setUp() {
        testUser = new User();
        testUser.setId(UUID.randomUUID());
        testUser.setLogin(login);
        testUser.setPassword("encodedPassword");
        testUser.setRole(Role.USER);
    }

    @Test
    void registerUser_Success() {
        when(userRepository.findByLogin(login)).thenReturn(Optional.empty());
        when(passwordEncoder.encode(password)).thenReturn("encodedPassword");
        when(userRepository.save(any(User.class))).thenReturn(testUser);

        UUID resultId = authService.registerUser(login, password);

        assertNotNull(resultId);
        assertEquals(testUser.getId(), resultId);
        verify(userRepository).save(any(User.class));
    }

    @Test
    void registerUser_ThrowsException_WhenUserExists() {
        when(userRepository.findByLogin(login)).thenReturn(Optional.of(testUser));

        assertThrows(UserAlreadyExistsException.class, () ->
                authService.registerUser(login, password)
        );
    }

    @Test
    void login_Success() {
        when(userRepository.findByLogin(login)).thenReturn(Optional.of(testUser));
        when(passwordEncoder.matches(password, testUser.getPassword())).thenReturn(true);
        when(jwtService.generateAccessToken(testUser)).thenReturn("access-token");
        when(jwtService.generateRefreshToken(testUser)).thenReturn("refresh-token");

        TokenResponse response = authService.login(login, password);

        assertNotNull(response);
        assertEquals("access-token", response.accessToken());
        assertEquals("refresh-token", response.refreshToken());
    }

    @Test
    void login_ThrowsException_WhenPasswordInvalid() {
        when(userRepository.findByLogin(login)).thenReturn(Optional.of(testUser));
        when(passwordEncoder.matches(anyString(), anyString())).thenReturn(false);

        assertThrows(AuthValidationException.class, () ->
                authService.login(login, "wrong_pass")
        );
    }

    @Test
    void validateToken_Success() {
        String authHeader = "Bearer valid-token";

        authService.validateToken(authHeader);

        verify(jwtService).validateToken("valid-token");
    }

    @Test
    void validateToken_ThrowsException_WhenHeaderMissing() {
        assertThrows(AuthValidationException.class, () -> authService.validateToken(null));
        assertThrows(AuthValidationException.class, () -> authService.validateToken("InvalidHeader"));
    }

    @Test
    void refreshToken_Success() {
        String oldRefreshToken = "old-refresh";
        Claims claims = mock(Claims.class);

        when(claims.get("type")).thenReturn("refresh");
        when(claims.get("user_id")).thenReturn(testUser.getId().toString());
        when(jwtService.extractClaims(oldRefreshToken)).thenReturn(claims);
        when(userRepository.findById(testUser.getId())).thenReturn(Optional.of(testUser));
        when(jwtService.generateAccessToken(testUser)).thenReturn("new-access");
        when(jwtService.generateRefreshToken(testUser)).thenReturn("new-refresh");

        TokenResponse response = authService.refreshToken(oldRefreshToken);

        assertNotNull(response);
        assertEquals("new-access", response.accessToken());
        verify(jwtService).validateToken(oldRefreshToken);
    }

    @Test
    void rollbackRegistration_Success() {
        UUID userId = UUID.randomUUID();

        authService.rollbackRegistration(userId);

        verify(userRepository).deleteById(userId);
    }
}
