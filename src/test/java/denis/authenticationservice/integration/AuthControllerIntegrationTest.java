package denis.authenticationservice.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import denis.authenticationservice.dto.LoginRequest;
import denis.authenticationservice.dto.RefreshTokenDto;
import denis.authenticationservice.dto.RegisterRequest;
import denis.authenticationservice.entity.Role;
import denis.authenticationservice.entity.User;
import denis.authenticationservice.repository.UserRepository;
import denis.authenticationservice.service.impl.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureMockMvc
@Testcontainers
public class AuthControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @Container
    static PostgreSQLContainer<?> postgres = new PostgreSQLContainer<>("postgres:16.1");

    @DynamicPropertySource
    static void setProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("jwt.secret.key", () -> "dGhpcy1pcy1hLXZlcnktc2VjdXJlLWtleS1mb3Itand0LXNpZ25pbmctMjg0ODU3MzgK");
        registry.add("jwt.access.expiration", () -> "3600000");
        registry.add("jwt.refresh.expiration", () -> "86400000");
        registry.add("loki.url", ()-> "http://localhost:3100/loki/api/v1/push");
        registry.add("management.otlp.tracing.endpoint", ()-> "http://tempo:4318/v1/traces");
    }

    @BeforeEach
    void setUp() {
        userRepository.deleteAll();
    }

    @Test
    void registerUser_shouldCreateUserAndReturnId() throws Exception {
        RegisterRequest request = new RegisterRequest("newuser", "password123");

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andExpect(status().isCreated())
                .andExpect(content().string(org.hamcrest.Matchers.notNullValue()));

        assertThat(userRepository.findByLogin("newuser")).isPresent();
    }

    @Test
    void login_shouldReturnTokensForValidCredentials() throws Exception {
        User user = new User();
        user.setLogin("login-test");
        user.setPassword(passwordEncoder.encode("secret"));
        user.setRole(Role.USER);
        userRepository.save(user);

        LoginRequest loginRequest = new LoginRequest("login-test", "secret");

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(loginRequest)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists())
                .andExpect(jsonPath("$.refreshToken").exists());
    }

    @Test
    void validateToken_shouldReturn200ForValidToken() throws Exception {
        User user = new User();
        user.setLogin("validator");
        user.setPassword("validator");
        user.setRole(Role.USER);
        user = userRepository.save(user);

        String token = jwtService.generateAccessToken(user);

        mockMvc.perform(get("/api/auth/validate")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void refreshToken_shouldReturnNewTokens() throws Exception {
        User user = new User();
        user.setLogin("refresher");
        user.setPassword("refresher");
        user.setRole(Role.USER);
        user = userRepository.save(user);

        String refreshToken = jwtService.generateRefreshToken(user);
        RefreshTokenDto dto = new RefreshTokenDto(refreshToken);

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(dto)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").exists());
    }

    @Test
    @WithMockUser(authorities = "ADMIN")
    void rollback_shouldDeleteUser() throws Exception {
        User userToRollback = new User();
        userToRollback.setLogin("rollback-me");
        userToRollback.setPassword("pass");
        userToRollback.setRole(Role.USER);
        userToRollback = userRepository.save(userToRollback);

        mockMvc.perform(delete("/api/auth/rollback/{userId}", userToRollback.getId()))
                .andExpect(status().isNoContent());

        assertThat(userRepository.findById(userToRollback.getId())).isEmpty();
    }
}
