package com.springboot.auth.jwt;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.io.Encoders;
import io.jsonwebtoken.security.Keys;
import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.util.Base64;
import java.util.Calendar;
import java.util.Date;
import java.util.Map;

@Component
public class JwtTokenizer {

    @Getter
    @Value("${jwt.key}")
    private String secretKey;

    @Getter
    @Value("${jwt.access-token-expiration-minutes}")
    private int accessTokenExpirationMinutes;

    @Getter
    @Value("${jwt.refresh-token-expiration-minutes}")
    private int refreshTokenExpirationMinutes;

    public String generateAccessToken(Map<String, Object> claims, String subject) {
        try {
            JWSSigner signer = new MACSigner(secretKey.getBytes(StandardCharsets.UTF_8));

            Date expiration = new Date(System.currentTimeMillis() + accessTokenExpirationMinutes * 60 * 1000);

            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject(subject)
                    .claim("roles", claims.get("roles"))
                    .expirationTime(expiration)
                    .issueTime(new Date())
                    .issuer("example.com")
                    .build();

            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader(JWSAlgorithm.HS256),
                    claimsSet
            );

            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (Exception e) {
            throw new RuntimeException("JWT 발급 실패", e);
        }
    }

    public String generateRefreshToken(String subject) {
        try {
            JWSSigner signer = new MACSigner(secretKey.getBytes(StandardCharsets.UTF_8));

            Date expiration = new Date(System.currentTimeMillis() + refreshTokenExpirationMinutes * 60 * 1000);

            JWTClaimsSet claimsSet = new JWTClaimsSet.Builder()
                    .subject(subject)
                    .expirationTime(expiration)
                    .issueTime(new Date())
                    .issuer("example.com")
                    .build();

            SignedJWT signedJWT = new SignedJWT(
                    new JWSHeader(JWSAlgorithm.HS256),
                    claimsSet
            );

            signedJWT.sign(signer);
            return signedJWT.serialize();
        } catch (Exception e) {
            throw new RuntimeException("JWT 발급 실패", e);
        }
    }

    public Map<String, Object> getClaims(String token) {
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSVerifier verifier = new MACVerifier(secretKey.getBytes(StandardCharsets.UTF_8));

            if (!signedJWT.verify(verifier)) {
                throw new RuntimeException("JWT 검증 실패");
            }

            JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
            return claimsSet.getClaims();
        } catch (Exception e) {
            throw new RuntimeException("JWT 파싱 실패", e);
        }
    }
}

// jjwt를 사용한 코드
//@Component
//public class JwtTokenizer {
//    @Getter
//    @Value("${jwt.key}")
//    private String secretKey;
//
//    @Getter
//    @Value("${jwt.access-token-expiration-minutes}")
//    private int accessTokenExpirationMinutes;
//
//    @Getter
//    @Value("${jwt.refresh-token-expiration-minutes}")
//    private int refreshTokenExpirationMinutes;
//
//    public String encodeBase64SecretKey(String secretKey) {
//        return Encoders.BASE64.encode(secretKey.getBytes(StandardCharsets.UTF_8));
//    }
//
//    public String generateAccessToken(Map<String, Object> claims,
//                                      String subject,
//                                      Date expiration,
//                                      String base64EncodedSecretKey) {
//        return Jwts.builder()
//                .setClaims(claims)
//                .setSubject(subject)
//                .setIssuedAt(Calendar.getInstance().getTime())
//                .setExpiration(expiration)
//                .signWith(getKeyFromBase64EncodedSecretKey(base64EncodedSecretKey))
//                .compact();
//    }
//
//    public String generateRefreshToken(String subject,
//                                      Date expiration,
//                                      String base64EncodedSecretKey) {
//        return Jwts.builder()
//                .setSubject(subject)
//                .setIssuedAt(Calendar.getInstance().getTime())
//                .setExpiration(expiration)
//                .signWith(getKeyFromBase64EncodedSecretKey(base64EncodedSecretKey))
//                .compact();
//    }
//
//    public void verifySignature(String jws, String base64EncodedSecretKey) {
//        Jwts.parserBuilder()
//                .setSigningKey(getKeyFromBase64EncodedSecretKey(base64EncodedSecretKey))
//                .build()
//                .parseClaimsJws(jws);
//    }
//
//    public Jws<Claims> getClaims(String jws, String base64EncodedSecretKey) {
//        return Jwts.parserBuilder()
//                .setSigningKey(getKeyFromBase64EncodedSecretKey(base64EncodedSecretKey))
//                .build()
//                .parseClaimsJws(jws);
//    }
//
//    public Key getKeyFromBase64EncodedSecretKey(String base64EncodedSecretKey) {
//        byte[] keyBytes = Decoders.BASE64.decode(base64EncodedSecretKey);
//        Key key = Keys.hmacShaKeyFor(keyBytes);
//        return key;
//    }
//
//    public Date getTokenExpiration(int expirationMinutes) {
//        Calendar calendar = Calendar.getInstance();
//        calendar.add(Calendar.MINUTE, expirationMinutes);
//        return calendar.getTime();
//    }
//}
