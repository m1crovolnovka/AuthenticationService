package denis.authenticationservice.service.impl;

import denis.authenticationservice.entity.Role;
import denis.authenticationservice.entity.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.security.SignatureException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Base64;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class JwtServiceTest {

    private JwtService jwtService;
    private User testUser;

    private final String testSecret = Base64.getEncoder().encodeToString(
            "super-secret-key-that-is-very-long-and-secure-enough-for-hs384-algorithm".getBytes()
    );

    @BeforeEach
    void setUp() {
        jwtService = new JwtService();

        ReflectionTestUtils.setField(jwtService, "secretKey", testSecret);
        ReflectionTestUtils.setField(jwtService, "accessExpiration", 3600000L); // 1 час
        ReflectionTestUtils.setField(jwtService, "refreshExpiration", 86400000L); // 24 часа

        testUser = new User();
        testUser.setId(UUID.randomUUID());
        testUser.setLogin("test_user");
        testUser.setRole(Role.USER);
    }

    @Test
    void generateAccessToken_ShouldContainCorrectClaims() {
        String token = jwtService.generateAccessToken(testUser);

        assertNotNull(token);
        Claims claims = jwtService.extractClaims(token);

        assertEquals(testUser.getId().toString(), claims.get("user_id").toString());
        assertEquals(Role.USER.name(), claims.get("role"));
        assertEquals("access", claims.get("type"));
    }

    @Test
    void generateRefreshToken_ShouldHaveRefreshType() {
        String token = jwtService.generateRefreshToken(testUser);

        Claims claims = jwtService.extractClaims(token);
        assertEquals("refresh", claims.get("type"));
    }

    @Test
    void validateToken_ShouldPassForValidToken() {
        String token = jwtService.generateAccessToken(testUser);

        assertDoesNotThrow(() -> jwtService.validateToken(token));
    }

    @Test
    void validateToken_ShouldThrowException_WhenTokenIsTampered() {
        String token = jwtService.generateAccessToken(testUser);
        String tamperedToken = token + "bad_signature";

        assertThrows(SignatureException.class, () -> jwtService.validateToken(tamperedToken));
    }

    @Test
    void validateToken_ShouldThrowException_WhenTokenExpired() {
        ReflectionTestUtils.setField(jwtService, "accessExpiration", -1000L);

        String expiredToken = jwtService.generateAccessToken(testUser);

        assertThrows(ExpiredJwtException.class, () -> jwtService.validateToken(expiredToken));
    }

    @Test
    void extractClaims_ShouldReturnProperData() {
        String token = jwtService.generateAccessToken(testUser);
        Claims claims = jwtService.extractClaims(token);

        assertEquals(testUser.getRole().name(), claims.get("role"));
        assertNotNull(claims.getIssuedAt());
        assertNotNull(claims.getExpiration());
    }
}
