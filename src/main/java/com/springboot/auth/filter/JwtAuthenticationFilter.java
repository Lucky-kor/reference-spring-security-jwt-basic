package com.springboot.auth.filter;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.springboot.auth.dto.LoginDto;
import com.springboot.auth.jwt.JwtTokenizer;
import com.springboot.member.entity.Member;
import lombok.SneakyThrows;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

public class JwtAuthenticationFilter extends UsernamePasswordAuthenticationFilter {
    private final AuthenticationManager authenticationManager;
    private final JwtTokenizer jwtTokenizer;

    public JwtAuthenticationFilter(AuthenticationManager authenticationManager, JwtTokenizer jwtTokenizer) {
        this.authenticationManager = authenticationManager;
        this.jwtTokenizer = jwtTokenizer;
    }

    @SneakyThrows
    @Override
    public Authentication attemptAuthentication(HttpServletRequest request, HttpServletResponse response) {
        // request에서 아이디랑 패스워드 뽑아내서 LoginDto 형태로 역직렬화
        ObjectMapper objectMapper = new ObjectMapper();
        LoginDto loginDto = objectMapper.readValue(request.getInputStream(), LoginDto.class);
        // Authentication 만들기 -> Authentication의 구현체는 기존과 같이 UsernamePasswordAuthenticationToken
        UsernamePasswordAuthenticationToken authenticationToken
                = new UsernamePasswordAuthenticationToken(loginDto.getUsername(), loginDto.getPassword());

        // AuthenticationManager한테 위임
        return authenticationManager.authenticate(authenticationToken);
    }

    @Override
    protected void successfulAuthentication(HttpServletRequest request,
                                            HttpServletResponse response,
                                            FilterChain chain,
                                            Authentication authResult) throws ServletException, IOException {
        // 1. 회원 정보 조회(Authentication에서 가져옴)
        Member member = (Member) authResult.getPrincipal();
        // 2. 토큰 생성(Access, Refresh)
        String accessToken = delegateAccessToken(member);
        String refreshToken = delegateRefreshToken(member);

        // 3. 토큰 response에 할당
        response.setHeader("Authorization", "Bearer " + accessToken);
        response.setHeader("Refresh", refreshToken);

        // 리프래시토큰을 쿠키에 할당
        Cookie refreshTokenCookie = new Cookie("refreshToken", refreshToken);
        refreshTokenCookie.setHttpOnly(true);
        refreshTokenCookie.setPath("/");
//        refreshTokenCookie.setSecure(true);
        refreshTokenCookie.setMaxAge(60 * 60 * 24 * 7);

        response.addCookie(refreshTokenCookie);

        this.getSuccessHandler().onAuthenticationSuccess(request, response, authResult);
    }

    private String delegateAccessToken(Member member) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("username", member.getEmail());
        claims.put("roles", member.getRoles());
        claims.put("memberId", member.getMemberId());

        String subject = member.getEmail();
//        int accessTokenExpirationMinutes = jwtTokenizer.getAccessTokenExpirationMinutes();
//        Date expiration = jwtTokenizer.getTokenExpiration(accessTokenExpirationMinutes);
//        String base64EncodedSecretKey = jwtTokenizer.encodeBase64SecretKey(
//                jwtTokenizer.getSecretKey());

//        String accessToken = jwtTokenizer.generateAccessToken(
//                claims, subject, expiration, base64EncodedSecretKey);
        String accessToken = jwtTokenizer.generateAccessToken(
                claims, subject);

        return accessToken;
    }

    private String delegateRefreshToken(Member member) {
        String subject = member.getEmail();
//        int accessTokenExpirationMinutes = jwtTokenizer.getRefreshTokenExpirationMinutes();
//        Date expiration = jwtTokenizer.getTokenExpiration(accessTokenExpirationMinutes);
//        String base64EncodedSecretKey = jwtTokenizer.encodeBase64SecretKey(
//                jwtTokenizer.getSecretKey());

        String refreshToken = jwtTokenizer.generateRefreshToken(
                subject);

        return refreshToken;
    }
}
