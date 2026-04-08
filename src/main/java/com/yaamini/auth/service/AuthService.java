package com.yaamini.auth.service;

import com.yaamini.auth.security.JwtTokenProvider;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.stereotype.Service;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

@Service
@RequiredArgsConstructor
@Slf4j
public class AuthService {

    private final JwtTokenProvider tokenProvider;
    private final AuthenticationManager authManager;
    private final RedisTemplate<String, String> redisTemplate;

    public record TokenResponse(String accessToken, String refreshToken, String tokenType, long expiresIn) {}
    public record LoginRequest(String email, String password) {}

    public TokenResponse login(LoginRequest request) {
        var auth = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.email(), request.password()));
        String userId = auth.getName();
        String access  = tokenProvider.generateAccessToken(userId, Set.of("ROLE_USER"));
        String refresh = tokenProvider.generateRefreshToken(userId);
        redisTemplate.opsForValue().set("refresh:" + userId + ":" + UUID.randomUUID(), refresh, 7, TimeUnit.DAYS);
        log.info("User {} logged in", userId);
        return new TokenResponse(access, refresh, "Bearer", 900);
    }

    public TokenResponse refreshToken(String refreshToken) {
        if (!tokenProvider.isValid(refreshToken)) throw new IllegalArgumentException("Invalid refresh token");
        String userId = tokenProvider.validateAndParseClaims(refreshToken).getSubject();
        return new TokenResponse(
                tokenProvider.generateAccessToken(userId, Set.of("ROLE_USER")),
                tokenProvider.generateRefreshToken(userId),
                "Bearer", 900);
    }
}
