package denis.authenticationservice.controller;

import denis.authenticationservice.dto.LoginRequest;
import denis.authenticationservice.dto.RefreshTokenDto;
import denis.authenticationservice.dto.RegisterRequest;
import denis.authenticationservice.dto.TokenResponse;
import denis.authenticationservice.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/register")
    public ResponseEntity<String> registerUser(@Valid @RequestBody RegisterRequest request) {
        UUID userId = authService.registerUser(request.login(), request.password());
        return ResponseEntity.status(HttpStatus.CREATED).body(userId.toString());
    }

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request.login(), request.password()));
    }

    @GetMapping("/validate")
    public ResponseEntity<String> validateToken(@RequestHeader("Authorization") String authHeader) {
        authService.validateToken(authHeader);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refreshToken(@Valid @RequestBody RefreshTokenDto refreshToken) {
        return ResponseEntity.ok(authService.refreshToken(refreshToken.refreshToken()));
    }

    @DeleteMapping("/rollback/{userId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void rollbackRegistration(@PathVariable UUID userId) {
        authService.rollbackRegistration(userId);
    }

}